#include "inputshare_windows.h"
#include <aclapi.h>
#include <shellapi.h>
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <stddef.h>
#include <wchar.h>

_Static_assert(sizeof(LONG) == 4 && sizeof(LONG64) == 8, "Ledger ABI mismatch");
_Static_assert(offsetof(isw_ledger, deadline) % 8 == 0, "Interlocked deadline must be aligned");

static DWORD user_security(SECURITY_DESCRIPTOR *descriptor, PACL *acl, TOKEN_USER **user) {
    HANDLE token = NULL;
    *acl = NULL;
    *user = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return GetLastError();
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    if (!size) { DWORD error = GetLastError(); CloseHandle(token); return error; }
    *user = malloc(size);
    if (!*user) { CloseHandle(token); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!GetTokenInformation(token, TokenUser, *user, size, &size)) {
        DWORD error = GetLastError(); CloseHandle(token); return error;
    }
    CloseHandle(token);
    EXPLICIT_ACCESSW access = {0};
    access.grfAccessPermissions = GENERIC_ALL;
    access.grfAccessMode = SET_ACCESS;
    access.grfInheritance = NO_INHERITANCE;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.TrusteeType = TRUSTEE_IS_USER;
    access.Trustee.ptstrName = (*user)->User.Sid;
    DWORD error = SetEntriesInAclW(1, &access, NULL, acl);
    if (error) return error;
    if (!InitializeSecurityDescriptor(descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(descriptor, TRUE, *acl, FALSE) ||
        !SetSecurityDescriptorControl(descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED))
        return GetLastError();
    return ERROR_SUCCESS;
}

static void close_handle(HANDLE *handle) {
    if (*handle) CloseHandle(*handle);
    *handle = NULL;
}

void isw_supervisor_close(isw_runtime *r) {
    if (r->ledger) {
        // On orderly close no output method can still be executing: wrappers
        // are thread-affine and the last runtime reference is being dropped.
        InterlockedCompareExchange(&r->ledger->state, ISW_SHUTDOWN, ISW_RUNNING);
        if (r->wake) SetEvent(r->wake);
        UnmapViewOfFile(r->ledger);
        r->ledger = NULL;
    }
    // Do not kill or wait indefinitely for the child. It owns its own mapping,
    // events and parent-process handle, including through parent process exit.
    close_handle(&r->child);
    close_handle(&r->parent);
    close_handle(&r->mapping);
    close_handle(&r->wake);
    close_handle(&r->ready);
}

DWORD isw_supervisor_start(isw_runtime *r) {
    SECURITY_DESCRIPTOR descriptor;
    PACL acl = NULL;
    TOKEN_USER *user = NULL;
    PPROC_THREAD_ATTRIBUTE_LIST attributes = NULL;
    WCHAR *exe = NULL, *command = NULL;
    DWORD error = user_security(&descriptor, &acl, &user);
    if (error) goto done;
    SECURITY_ATTRIBUTES security = { sizeof security, &descriptor, TRUE };
    // Ledger and communication handles are unnamed and inherited only by
    // the supervisor, through STARTUPINFOEX's explicit allowlist.
    r->mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, &security, PAGE_READWRITE,
                                    0, sizeof(isw_ledger), NULL);
    r->wake = CreateEventW(&security, FALSE, FALSE, NULL);
    r->ready = CreateEventW(&security, TRUE, FALSE, NULL);
    if (!r->mapping || !r->wake || !r->ready) { error = GetLastError(); goto done; }
    r->ledger = MapViewOfFile(r->mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(isw_ledger));
    if (!r->ledger) { error = GetLastError(); goto done; }
    ZeroMemory(r->ledger, sizeof *r->ledger);
    r->ledger->magic = ISW_MAGIC;
    r->ledger->size = sizeof *r->ledger;
    r->ledger->parent_id = GetCurrentProcessId();
    r->ledger->session_id = r->notifications.session_id;
    InterlockedExchange(&r->ledger->state, ISW_RUNNING);
    // Termination is needed to quiesce an expired/stalled parent before key-up
    // injection. A mutex in parent memory cannot make that guarantee.
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &r->parent,
                         SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, TRUE, 0)) {
        error = GetLastError(); goto done;
    }
    SIZE_T bytes = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &bytes);
    attributes = malloc(bytes);
    if (!attributes) { error = ERROR_NOT_ENOUGH_MEMORY; goto done; }
    if (!InitializeProcThreadAttributeList(attributes, 1, 0, &bytes)) {
        free(attributes); attributes = NULL; error = GetLastError(); goto done;
    }
    HANDLE inherited[] = { r->mapping, r->parent, r->wake, r->ready };
    if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   inherited, sizeof inherited, NULL, NULL)) {
        error = GetLastError(); goto done;
    }
    exe = calloc(32768, sizeof(WCHAR));
    command = calloc(33024, sizeof(WCHAR));
    if (!exe || !command) { error = ERROR_NOT_ENOUGH_MEMORY; goto done; }
    DWORD length = GetModuleFileNameW(NULL, exe, 32768);
    if (!length || length >= 32768) { error = ERROR_INSUFFICIENT_BUFFER; goto done; }
    if (swprintf_s(command, 33024, L"\"%ls\" --supervise %llu %llu %llu %llu", exe,
                   (unsigned long long)(uintptr_t)r->mapping,
                   (unsigned long long)(uintptr_t)r->parent,
                   (unsigned long long)(uintptr_t)r->wake,
                   (unsigned long long)(uintptr_t)r->ready) < 0) {
        error = ERROR_INSUFFICIENT_BUFFER; goto done;
    }
    DWORD flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW;
    BOOL in_job = FALSE;
    if (!IsProcessInJob(GetCurrentProcess(), NULL, &in_job)) { error = GetLastError(); goto done; }
    if (in_job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
        if (!QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation, &limits,
                                        sizeof limits, NULL)) { error = GetLastError(); goto done; }
        DWORD job_flags = limits.BasicLimitInformation.LimitFlags;
        if (job_flags & JOB_OBJECT_LIMIT_BREAKAWAY_OK) flags |= CREATE_BREAKAWAY_FROM_JOB;
        else if ((job_flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) &&
                 !(job_flags & JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)) {
            // Refuse an arrangement known to kill recovery with the helper.
            error = ERROR_NOT_SUPPORTED; goto done;
        }
    }
    STARTUPINFOEXW startup = {0};
    startup.StartupInfo.cb = sizeof startup;
    startup.lpAttributeList = attributes;
    PROCESS_INFORMATION process = {0};
    if (!CreateProcessW(exe, command, NULL, NULL, TRUE, flags, NULL, NULL,
                         &startup.StartupInfo, &process)) { error = GetLastError(); goto done; }
    CloseHandle(process.hThread);
    r->child = process.hProcess;
    for (unsigned i = 0; i < sizeof inherited / sizeof inherited[0]; ++i)
        SetHandleInformation(inherited[i], HANDLE_FLAG_INHERIT, 0);
    HANDLE ready[] = { r->ready, r->child };
    DWORD wait = WaitForMultipleObjects(2, ready, FALSE, 5000);
    if (wait != WAIT_OBJECT_0 || WaitForSingleObject(r->child, 0) != WAIT_TIMEOUT) {
        error = wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : ERROR_PROCESS_ABORTED;
        DWORD status;
        if (GetExitCodeProcess(r->child, &status) && status == ERROR_BUSY) error = ERROR_BUSY;
        // Startup has not admitted any input. This is only our failed child.
        TerminateProcess(r->child, error);
        WaitForSingleObject(r->child, 1000);
        goto done;
    }
    error = ERROR_SUCCESS;
done:
    if (attributes) { DeleteProcThreadAttributeList(attributes); free(attributes); }
    if (acl) LocalFree(acl);
    free(user); free(exe); free(command);
    if (error) isw_supervisor_close(r);
    return error;
}

static int parse_handle(const WCHAR *text, HANDLE *handle) {
    if (!*text) return 0;
    for (const WCHAR *p = text; *p; ++p) if (*p < L'0' || *p > L'9') return 0;
    WCHAR *end;
    errno = 0;
    unsigned long long value = _wcstoui64(text, &end, 10);
    if (errno == ERANGE || *end || !value || value > UINTPTR_MAX) return 0;
    *handle = (HANDLE)(uintptr_t)value;
    DWORD flags;
    return GetHandleInformation(*handle, &flags) != 0;
}

static int ledger_empty(isw_ledger *ledger) {
    for (unsigned i = 0; i < ISW_KEY_SLOTS; ++i)
        if (InterlockedCompareExchange(&ledger->keys[i], 0, 0)) return 0;
    for (unsigned i = 0; i < 5; ++i)
        if (InterlockedCompareExchange(&ledger->buttons[i], 0, 0)) return 0;
    return 1;
}

DWORD isw_supervise(void) {
    int argc = 0;
    WCHAR **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    HANDLE mapping = NULL, parent = NULL, wake = NULL, ready = NULL, receiver = NULL;
    isw_ledger *ledger = NULL;
    isw_window notifications = {0};
    DWORD error = ERROR_INVALID_PARAMETER;
    if (!argv || argc != 6 || wcscmp(argv[1], L"--supervise") ||
        !parse_handle(argv[2], &mapping) || !parse_handle(argv[3], &parent) ||
        !parse_handle(argv[4], &wake) || !parse_handle(argv[5], &ready)) goto done;
    HANDLE inherited[] = { mapping, parent, wake, ready };
    for (unsigned i = 0; i < sizeof inherited / sizeof inherited[0]; ++i) {
        if (!SetHandleInformation(inherited[i], HANDLE_FLAG_INHERIT, 0)) {
            error = GetLastError(); goto done;
        }
    }
    // Handle values are not capabilities unless inherited from our parent.
    // Validate process identity, ABI, session, initial state and ledger before
    // acknowledging startup; malformed CLI invocations never inject anything.
    ledger = MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(isw_ledger));
    if (!ledger) { error = GetLastError(); goto done; }
    DWORD parent_id = GetProcessId(parent), session_id = 0;
    if (ledger->magic != ISW_MAGIC || ledger->size != sizeof *ledger || !parent_id ||
        parent_id == GetCurrentProcessId() || parent_id != ledger->parent_id ||
        !ProcessIdToSessionId(parent_id, &session_id) || session_id != ledger->session_id ||
        !ProcessIdToSessionId(GetCurrentProcessId(), &session_id) || session_id != ledger->session_id ||
        InterlockedCompareExchange(&ledger->state, 0, 0) != ISW_RUNNING ||
        InterlockedCompareExchange64(&ledger->deadline, 0, 0) != 0 || !ledger_empty(ledger)) goto done;
    // A supervisor can outlive the helper after a desktop lock or rejected
    // key-up. Never let delayed cleanup cancel a newer session's held inputs.
    SetLastError(ERROR_SUCCESS);
    receiver = CreateMutexW(NULL, FALSE, L"Local\\InputShare.Receiver.v1");
    if (!receiver) { error = GetLastError(); goto done; }
    if (GetLastError() == ERROR_ALREADY_EXISTS) { error = ERROR_BUSY; goto done; }
    error = isw_window_open(&notifications, 0, NULL);
    if (error) goto done;
    if (!SetEvent(ready)) { error = GetLastError(); goto done; }
    close_handle(&ready);
    HANDLE wait_handles[] = { parent, wake };
    for (;;) {
        DWORD wait = WaitForMultipleObjects(2, wait_handles, FALSE, 50);
        if (wait == WAIT_FAILED) { error = GetLastError(); break; }
        DWORD pump_error = isw_pump(notifications.thread_id, 0);
        int exited = WaitForSingleObject(parent, 0) == WAIT_OBJECT_0;
        LONG64 deadline = InterlockedCompareExchange64(&ledger->deadline, 0, 0);
        LONG state = InterlockedCompareExchange(&ledger->state, 0, 0);
        if (state == ISW_RUNNING && (exited || pump_error || notifications.stopped ||
            (deadline && (uint64_t)deadline <= GetTickCount64()) || !isw_desktop_active(ledger->session_id))) {
            InterlockedCompareExchange(&ledger->state, ISW_REVOKED, ISW_RUNNING);
            state = InterlockedCompareExchange(&ledger->state, 0, 0);
        }
        if (state == ISW_RUNNING) continue;
        if (state != ISW_SHUTDOWN && state != ISW_REVOKED) { error = ERROR_INVALID_DATA; break; }
        if (state == ISW_REVOKED && !exited) {
            // A stopped thread may resume after expiry and inject a key-down
            // after recovery. Wait for process death BEFORE sending any ups.
            if (!TerminateProcess(parent, ERROR_TIMEOUT) && WaitForSingleObject(parent, 0) != WAIT_OBJECT_0) {
                error = GetLastError(); break; // No unsafe claim of recovery.
            }
            if (WaitForSingleObject(parent, 5000) != WAIT_OBJECT_0) { error = ERROR_TIMEOUT; break; }
        }
        if (ledger_empty(ledger)) { error = ERROR_SUCCESS; break; }
        if (isw_desktop_active(ledger->session_id) && isw_release_ledger(ledger)) {
            error = ERROR_SUCCESS; break;
        }
        // Lock, sleep and user switching can make SendInput unavailable. Keep
        // the ledger and retry only on this user's original Default desktop.
        // There is no attempt to enter Winlogon/UAC/another user's desktop.
        // The parent's signaled handle must not turn this into a busy loop.
        WaitForSingleObject(wake, 100);
    }
done:
    isw_window_close(&notifications);
    if (ledger) UnmapViewOfFile(ledger);
    if (argv) LocalFree(argv);
    close_handle(&mapping); close_handle(&parent); close_handle(&wake); close_handle(&ready);
    close_handle(&receiver);
    return error;
}
