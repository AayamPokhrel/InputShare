#include "inputshare_windows.h"
#include <wtsapi32.h>
#include <dbt.h>
#include <hidsdi.h>
#include <ntddkbd.h>
#include <ntddmou.h>
#include <powrprof.h>
#include <stdlib.h>
#include <wchar.h>

#define ISW_HOTKEY_ID 0x4953
static isw_runtime *runtime;
static SRWLOCK runtime_lock = SRWLOCK_INIT;
static const WCHAR window_class[] = L"InputShare.Native.Notifications.v1";
static const GUID session_display_status =
    {0x2b84c20e, 0xad23, 0x4ddf, {0x93, 0xdb, 0x05, 0xff, 0xbd, 0x7e, 0xfc, 0xa5}};

uint64_t isw_now_ms(void) { return GetTickCount64(); }

static int object_name(HANDLE object, const WCHAR *expected) {
    WCHAR name[256];
    DWORD bytes = 0;
    return GetUserObjectInformationW(object, UOI_NAME, name, sizeof name, &bytes) &&
           bytes <= sizeof name && !_wcsicmp(name, expected);
}

int isw_desktop_active(DWORD session_id) {
    DWORD current;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &current) || current != session_id ||
        session_id != WTSGetActiveConsoleSessionId() || GetSystemMetrics(SM_REMOTESESSION)) return 0;
    LPWSTR data = NULL;
    DWORD bytes = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id,
                                     WTSConnectState, &data, &bytes)) return 0;
    int active = bytes == sizeof(WTS_CONNECTSTATE_CLASS) &&
                 *(WTS_CONNECTSTATE_CLASS *)data == WTSActive;
    WTSFreeMemory(data);
    if (!active) return 0;
    data = NULL;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id,
                                     WTSSessionInfoEx, &data, &bytes)) return 0;
    active = bytes >= sizeof(WTSINFOEXW) && ((WTSINFOEXW *)data)->Level == 1 &&
             ((WTSINFOEXW *)data)->Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_UNLOCK;
    WTSFreeMemory(data);
    if (!active || !object_name(GetProcessWindowStation(), L"WinSta0") ||
        !object_name(GetThreadDesktop(GetCurrentThreadId()), L"Default")) return 0;
    return isw_input_desktop();
}

int isw_input_desktop(void) {
    HDESK desktop = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!desktop) return 0;
    int active = object_name(desktop, L"Default");
    CloseDesktop(desktop);
    return active;
}

void isw_runtime_revoke(isw_runtime *r) {
    if (!r) return;
    r->notifications.stopped = 1;
    if (r->ledger) {
        InterlockedCompareExchange(&r->ledger->state, ISW_REVOKED, ISW_RUNNING);
        SetEvent(r->wake);
    }
}

static LRESULT CALLBACK window_proc(HWND hwnd, UINT message, WPARAM wparam, LPARAM lparam) {
    isw_window *w = (isw_window *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    if (message == WM_NCCREATE) {
        w = ((CREATESTRUCTW *)lparam)->lpCreateParams;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)w);
    }
    if (w) {
        switch (message) {
        case WM_DEVICECHANGE:
            if (wparam == DBT_DEVICEARRIVAL || wparam == DBT_DEVICEREMOVECOMPLETE ||
                wparam == DBT_DEVNODES_CHANGED) w->changed = 1;
            break;
        case WM_WTSSESSION_CHANGE:
            w->changed = 1;
            if ((DWORD)lparam == w->session_id &&
                (wparam == WTS_SESSION_LOCK || wparam == WTS_CONSOLE_DISCONNECT ||
                 wparam == WTS_REMOTE_CONNECT || wparam == WTS_SESSION_LOGOFF)) {
                w->stopped = 1;
                isw_runtime_revoke(w->runtime);
            }
            break;
        case WM_POWERBROADCAST:
            w->changed = 1;
            if (wparam == PBT_APMSUSPEND || wparam == PBT_APMQUERYSUSPEND) {
                w->stopped = 1;
                isw_runtime_revoke(w->runtime);
            } else if (wparam == PBT_POWERSETTINGCHANGE && lparam) {
                const POWERBROADCAST_SETTING *setting = (const POWERBROADCAST_SETTING *)lparam;
                if (IsEqualGUID(&setting->PowerSetting, &session_display_status) &&
                    setting->DataLength == sizeof(DWORD) && *(const DWORD *)setting->Data == 0) {
                    w->stopped = 1;
                    isw_runtime_revoke(w->runtime);
                }
            }
            return TRUE;
        case WM_HOTKEY:
            if (w->hotkey_registered && wparam == ISW_HOTKEY_ID) {
                w->pressed = 1;
                w->stopped = 1;
                isw_runtime_revoke(w->runtime);
            }
            break;
        }
    }
    return DefWindowProcW(hwnd, message, wparam, lparam);
}

static HDEVNOTIFY device_notification(HWND window, const GUID *guid) {
    DEV_BROADCAST_DEVICEINTERFACE_W filter = {0};
    filter.dbcc_size = sizeof filter;
    filter.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE;
    filter.dbcc_classguid = *guid;
    return RegisterDeviceNotificationW(window, &filter, DEVICE_NOTIFY_WINDOW_HANDLE);
}

DWORD isw_window_open(isw_window *w, int hotkey, isw_runtime *r) {
    w->runtime = r;
    w->thread_id = GetCurrentThreadId();
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &w->session_id)) return GetLastError();
    WNDCLASSEXW cls = {0};
    cls.cbSize = sizeof cls;
    cls.lpfnWndProc = window_proc;
    cls.hInstance = GetModuleHandleW(NULL);
    cls.lpszClassName = window_class;
    if (!RegisterClassExW(&cls) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return GetLastError();
    // A hidden top-level window, not HWND_MESSAGE: it must receive power and
    // PnP broadcasts. It never takes focus, reads input or displays UI.
    w->window = CreateWindowExW(WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW, window_class, L"",
                                WS_POPUP, 0, 0, 0, 0, NULL, NULL, cls.hInstance, w);
    if (!w->window) return GetLastError();
    DWORD error = ERROR_SUCCESS;
    GUID hid;
    HidD_GetHidGuid(&hid);
    w->hid_notification = device_notification(w->window, &hid);
    w->keyboard_notification = device_notification(w->window, &GUID_DEVINTERFACE_KEYBOARD);
    w->mouse_notification = device_notification(w->window, &GUID_DEVINTERFACE_MOUSE);
    if (!w->hid_notification || !w->keyboard_notification || !w->mouse_notification) {
        error = GetLastError(); goto fail;
    }
    if (!WTSRegisterSessionNotification(w->window, NOTIFY_FOR_THIS_SESSION)) {
        error = GetLastError(); goto fail;
    }
    w->wts_registered = 1;
    w->power_notification = RegisterPowerSettingNotification(w->window, &session_display_status,
                                                             DEVICE_NOTIFY_WINDOW_HANDLE);
    if (!w->power_notification) { error = GetLastError(); goto fail; }
    if (hotkey) {
        if (!RegisterHotKey(w->window, ISW_HOTKEY_ID, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, VK_ESCAPE)) {
            error = GetLastError(); goto fail;
        }
        w->hotkey_registered = 1;
    }
    return ERROR_SUCCESS;
fail:
    isw_window_close(w);
    return error ? error : ERROR_GEN_FAILURE;
}

void isw_window_close(isw_window *w) {
    if (w->hotkey_registered) UnregisterHotKey(w->window, ISW_HOTKEY_ID);
    if (w->power_notification) UnregisterPowerSettingNotification(w->power_notification);
    if (w->wts_registered) WTSUnRegisterSessionNotification(w->window);
    if (w->hid_notification) UnregisterDeviceNotification(w->hid_notification);
    if (w->keyboard_notification) UnregisterDeviceNotification(w->keyboard_notification);
    if (w->mouse_notification) UnregisterDeviceNotification(w->mouse_notification);
    if (w->window) DestroyWindow(w->window);
    ZeroMemory(w, sizeof *w);
}

DWORD isw_pump(DWORD thread_id, uint32_t timeout_ms) {
    if (thread_id != GetCurrentThreadId()) return ERROR_INVALID_THREAD_ID;
    if (timeout_ms) {
        DWORD result = MsgWaitForMultipleObjectsEx(0, NULL, timeout_ms, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (result == WAIT_FAILED) return GetLastError();
    }
    MSG message;
    unsigned count = 0;
    while (count++ < 4096 && PeekMessageW(&message, NULL, 0, 0, PM_REMOVE)) {
        if (message.message == WM_QUIT) {
            PostQuitMessage((int)message.wParam);
            AcquireSRWLockShared(&runtime_lock);
            if (runtime && runtime->notifications.thread_id == thread_id) isw_runtime_revoke(runtime);
            ReleaseSRWLockShared(&runtime_lock);
            return ERROR_CANCELLED;
        }
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return ERROR_SUCCESS;
}

DWORD isw_runtime_acquire(isw_runtime **out) {
    AcquireSRWLockExclusive(&runtime_lock);
    DWORD error = ERROR_SUCCESS;
    if (runtime) {
        if (runtime->notifications.thread_id != GetCurrentThreadId()) error = ERROR_INVALID_THREAD_ID;
        else { ++runtime->refs; *out = runtime; }
    } else {
        isw_runtime *r = calloc(1, sizeof *r);
        if (!r) error = ERROR_NOT_ENOUGH_MEMORY;
        else {
            error = isw_window_open(&r->notifications, 1, r);
            if (error) free(r);
            else { r->refs = 1; runtime = r; *out = r; }
        }
    }
    ReleaseSRWLockExclusive(&runtime_lock);
    return error;
}

DWORD isw_runtime_for_output(isw_runtime **out) {
    AcquireSRWLockExclusive(&runtime_lock);
    DWORD error = ERROR_ACCESS_DENIED;
    if (runtime && runtime->notifications.thread_id == GetCurrentThreadId() && runtime->sessions) {
        ++runtime->refs;
        *out = runtime;
        error = ERROR_SUCCESS;
    }
    ReleaseSRWLockExclusive(&runtime_lock);
    return error;
}

void isw_runtime_release(isw_runtime *r) {
    if (!r) return;
    AcquireSRWLockExclusive(&runtime_lock);
    if (!--r->refs) {
        isw_supervisor_close(r);
        isw_window_close(&r->notifications);
        runtime = NULL;
        free(r);
    }
    ReleaseSRWLockExclusive(&runtime_lock);
}

DWORD isw_runtime_check(isw_runtime *r, int require_lease) {
    DWORD error = isw_pump(r->notifications.thread_id, 0);
    if (r->notifications.pressed) return ERROR_CANCELLED;
    if (error || r->notifications.stopped) {
        isw_runtime_revoke(r);
        return error ? error : ERROR_ACCESS_DENIED;
    }
    if (!r->ledger || !r->child || WaitForSingleObject(r->child, 0) != WAIT_TIMEOUT) {
        isw_runtime_revoke(r);
        // If only the child failed, this thread is still quiescent and can
        // release its own ledger. Simultaneous parent/child failure is not
        // recoverable by this user-mode backend.
        if (r->ledger && isw_desktop_active(r->notifications.session_id)) isw_release_ledger(r->ledger);
        return ERROR_PROCESS_ABORTED;
    }
    if (InterlockedCompareExchange(&r->ledger->state, 0, 0) != ISW_RUNNING) return ERROR_CANCELLED;
    LONG64 deadline = InterlockedCompareExchange64(&r->ledger->deadline, 0, 0);
    uint64_t now = GetTickCount64();
    if ((deadline && (uint64_t)deadline <= now) || (require_lease && !deadline)) {
        isw_runtime_revoke(r);
        return ERROR_TIMEOUT;
    }
    // WTS queries involve RPC. Notifications, lease checks, and the input
    // desktop check below remain synchronous even at high pointer rates.
    if (now >= r->next_session_check) {
        if (!isw_desktop_active(r->notifications.session_id)) {
            isw_runtime_revoke(r);
            return ERROR_ACCESS_DENIED;
        }
        r->next_session_check = now + 50;
    }
    return ERROR_SUCCESS;
}

static DWORD ordinary_token(void) {
    HANDLE token;
    TOKEN_ELEVATION elevation;
    DWORD bytes;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return GetLastError();
    DWORD error = ERROR_SUCCESS;
    if (!GetTokenInformation(token, TokenElevation, &elevation, sizeof elevation, &bytes))
        error = GetLastError();
    else if (elevation.TokenIsElevated) error = ERROR_BAD_TOKEN_TYPE;
    CloseHandle(token);
    return error;
}

DWORD isw_session_open(uint32_t ignored, isw_session **out) {
    (void)ignored;
    if (!out) return ERROR_INVALID_PARAMETER;
    *out = NULL;
    DWORD error = ordinary_token();
    if (error) return error;
    isw_session *s = calloc(1, sizeof *s);
    if (!s) return ERROR_NOT_ENOUGH_MEMORY;
    error = isw_runtime_acquire(&s->runtime);
    if (error) { free(s); return error; }
    if (!isw_desktop_active(s->runtime->notifications.session_id)) error = ERROR_ACCESS_DENIED;
    else if (!s->runtime->ledger) error = isw_supervisor_start(s->runtime);
    if (!error) error = isw_runtime_check(s->runtime, 0);
    if (error) { isw_runtime_release(s->runtime); free(s); return error; }
    ++s->runtime->sessions;
    *out = s;
    return ERROR_SUCCESS;
}

DWORD isw_session_check(isw_session *s) {
    return s ? isw_runtime_check(s->runtime, 0) : ERROR_INVALID_PARAMETER;
}

DWORD isw_session_watchdog(isw_session *s, uint64_t deadline_ms) {
    if (!s) return ERROR_INVALID_PARAMETER;
    DWORD error = isw_runtime_check(s->runtime, 0);
    if (error) return error;
    uint64_t now = GetTickCount64();
    if (deadline_ms <= now || deadline_ms - now > ISW_MAX_LEASE_MS || deadline_ms > INT64_MAX)
        return ERROR_INVALID_PARAMETER;
    InterlockedExchange64(&s->runtime->ledger->deadline, (LONG64)deadline_ms);
    SetEvent(s->runtime->wake);
    return ERROR_SUCCESS;
}

int isw_session_can_receive(isw_session *s) { return s && !isw_session_check(s); }

DWORD isw_session_wait(isw_session *s, uint32_t timeout_ms) {
    if (!s) return ERROR_INVALID_PARAMETER;
    DWORD error = isw_pump(s->runtime->notifications.thread_id, timeout_ms);
    return error ? error : isw_session_check(s);
}

void isw_session_close(isw_session *s) {
    if (!s) return;
    if (!--s->runtime->sessions && s->runtime->ledger) {
        // All Rust wrappers are thread-affine, so closing the last session is
        // an orderly gate closure even if outputs are dropped afterwards.
        InterlockedCompareExchange(&s->runtime->ledger->state, ISW_SHUTDOWN, ISW_RUNNING);
        SetEvent(s->runtime->wake);
    }
    isw_runtime_release(s->runtime);
    free(s);
}

DWORD isw_monitor_open(isw_monitor **out) {
    if (!out) return ERROR_INVALID_PARAMETER;
    *out = NULL;
    isw_monitor *m = calloc(1, sizeof *m);
    if (!m) return ERROR_NOT_ENOUGH_MEMORY;
    DWORD error = isw_window_open(&m->notifications, 0, NULL);
    if (error) { free(m); return error; }
    *out = m;
    return ERROR_SUCCESS;
}

DWORD isw_monitor_changed(isw_monitor *m, int *changed) {
    if (!m || !changed) return ERROR_INVALID_PARAMETER;
    DWORD error = isw_pump(m->notifications.thread_id, 0);
    if (error) return error;
    *changed = m->notifications.changed;
    m->notifications.changed = 0;
    return ERROR_SUCCESS;
}

DWORD isw_monitor_wait(isw_monitor *m, uint32_t timeout_ms) {
    return m ? isw_pump(m->notifications.thread_id, timeout_ms) : ERROR_INVALID_PARAMETER;
}

void isw_monitor_close(isw_monitor *m) {
    if (!m) return;
    isw_window_close(&m->notifications);
    free(m);
}

