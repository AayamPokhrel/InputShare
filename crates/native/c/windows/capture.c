#include "inputshare_windows.h"
#include "inputshare_filter.h"
#include <ntddkbd.h>
#include <stdlib.h>

struct isw_capture {
    HANDLE handle;
    HANDLE read_event;
    HANDLE ctrl_event;
};

uint32_t isw_scancode_to_usage(uint32_t make_code, uint32_t flags) {
    if (flags & KEY_E1) {
        return (make_code & 0xffu) == 0x45u ? 72u : 0u;
    }
    uint32_t scan = make_code & 0xffu;
    if (!scan) return 0;
    if ((flags & KEY_E0) && scan == 0x2au) return 0;
    uint32_t target = scan | ((flags & KEY_E0) ? ISW_EXTENDED : 0u);
    for (uint32_t i = 4; i < (uint32_t)(sizeof isw_key_codes / sizeof isw_key_codes[0]); ++i) {
        if (isw_key_codes[i] == target) return i;
    }
    if (!(flags & KEY_E0) && scan == 0x45u) return 83u;
    return 0;
}

static DWORD ioctl_sync(HANDLE handle, HANDLE event, DWORD code,
                        void *in_buf, DWORD in_size, void *out_buf, DWORD out_size, DWORD *bytes_out) {
    OVERLAPPED ov = {0};
    ov.hEvent = event;
    ResetEvent(event);
    DWORD bytes = 0;
    if (!DeviceIoControl(handle, code, in_buf, in_size, out_buf, out_size, &bytes, &ov)) {
        DWORD err = GetLastError();
        if (err != ERROR_IO_PENDING) return err ? err : ERROR_GEN_FAILURE;
        if (!GetOverlappedResult(handle, &ov, &bytes, TRUE)) {
            err = GetLastError();
            return err ? err : ERROR_GEN_FAILURE;
        }
    }
    if (bytes_out) *bytes_out = bytes;
    return ERROR_SUCCESS;
}

DWORD isw_capture_open(const char *instance_id, uint32_t kind, uint32_t lease_ms, isw_capture **out) {
    if (!instance_id || !*instance_id || !out ||
        (kind != INPUTSHARE_KIND_KEYBOARD && kind != INPUTSHARE_KIND_MOUSE)) {
        return ERROR_INVALID_PARAMETER;
    }
    *out = NULL;
    isw_capture *c = calloc(1, sizeof *c);
    if (!c) return ERROR_NOT_ENOUGH_MEMORY;
    c->handle = INVALID_HANDLE_VALUE;
    c->read_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    c->ctrl_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!c->read_event || !c->ctrl_event) {
        DWORD err = GetLastError();
        isw_capture_close(c);
        return err ? err : ERROR_NOT_ENOUGH_MEMORY;
    }

    INPUTSHARE_CAPTURE_REQUEST req = {0};
    req.version = INPUTSHARE_FILTER_VERSION;
    req.kind = kind;
    req.lease_ms = lease_ms;
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, instance_id, -1,
                             req.instance_id, INPUTSHARE_FILTER_MAX_ID)) {
        isw_capture_close(c);
        return ERROR_INVALID_PARAMETER;
    }

    c->handle = CreateFileW(INPUTSHARE_FILTER_DOS_NAME, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                            FILE_FLAG_OVERLAPPED, NULL);
    if (c->handle == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        isw_capture_close(c);
        return err ? err : ERROR_FILE_NOT_FOUND;
    }

    DWORD err = ioctl_sync(c->handle, c->ctrl_event, IOCTL_INPUTSHARE_CAPTURE,
                           &req, sizeof req, NULL, 0, NULL);
    if (err) {
        isw_capture_close(c);
        return err;
    }
    *out = c;
    return ERROR_SUCCESS;
}

DWORD isw_capture_renew(isw_capture *capture, uint32_t lease_ms) {
    if (!capture || capture->handle == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    INPUTSHARE_RENEW_REQUEST req = {0};
    req.version = INPUTSHARE_FILTER_VERSION;
    req.lease_ms = lease_ms;
    return ioctl_sync(capture->handle, capture->ctrl_event, IOCTL_INPUTSHARE_RENEW,
                      &req, sizeof req, NULL, 0, NULL);
}

DWORD isw_capture_read(isw_capture *capture, void *events_out, uint32_t capacity,
                       uint32_t *count_out, uint32_t *flags_out) {
    if (!capture || capture->handle == INVALID_HANDLE_VALUE || !events_out ||
        !count_out || !flags_out || capacity < INPUTSHARE_FILTER_MAX_EVENTS) {
        return ERROR_INVALID_PARAMETER;
    }
    *count_out = 0;
    *flags_out = 0;
    INPUTSHARE_EVENT_BATCH batch = {0};
    DWORD bytes = 0;
    DWORD err = ioctl_sync(capture->handle, capture->read_event, IOCTL_INPUTSHARE_READ_EVENTS,
                           NULL, 0, &batch, sizeof batch, &bytes);
    if (err) return err;
    if (bytes < sizeof(UINT32) * 4 || batch.version != INPUTSHARE_FILTER_VERSION ||
        batch.count > INPUTSHARE_FILTER_MAX_EVENTS) {
        return ERROR_INVALID_DATA;
    }
    if (batch.count) {
        memcpy(events_out, batch.events, (size_t)batch.count * sizeof(INPUTSHARE_KERNEL_EVENT));
    }
    *count_out = batch.count;
    *flags_out = batch.flags;
    return ERROR_SUCCESS;
}

void isw_capture_cancel(isw_capture *capture) {
    if (!capture || capture->handle == INVALID_HANDLE_VALUE) return;
    OVERLAPPED ov = {0};
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ev) {
        ov.hEvent = ev;
        if (!DeviceIoControl(capture->handle, IOCTL_INPUTSHARE_RELEASE, NULL, 0, NULL, 0, NULL, &ov) &&
            GetLastError() == ERROR_IO_PENDING) {
            DWORD unused = 0;
            GetOverlappedResult(capture->handle, &ov, &unused, TRUE);
        }
        CloseHandle(ev);
    }
    CancelIoEx(capture->handle, NULL);
}

void isw_capture_close(isw_capture *capture) {
    if (!capture) return;
    if (capture->handle != INVALID_HANDLE_VALUE) {
        isw_capture_cancel(capture);
        CloseHandle(capture->handle);
    }
    if (capture->read_event) CloseHandle(capture->read_event);
    if (capture->ctrl_event) CloseHandle(capture->ctrl_event);
    free(capture);
}
