#include "inputshare_windows.h"
#include <stdlib.h>

uint32_t isw_key_code(uint32_t usage) {
    return usage < sizeof isw_key_codes / sizeof isw_key_codes[0] ? isw_key_codes[usage] : 0;
}

DWORD isw_describe_key(uint32_t code, isw_key_description *description) {
    if (!description || !code || code >= ISW_KEY_SLOTS) return ERROR_INVALID_PARAMETER;
    int valid = 0;
    for (unsigned i = 0; i < sizeof isw_key_codes / sizeof isw_key_codes[0]; ++i)
        if (isw_key_codes[i] == code) { valid = 1; break; }
    if (!valid) return ERROR_NOT_SUPPORTED;
    description->scan = code & ISW_VIRTUAL ? 0 : code & 0xff;
    description->virtual_key = code & ISW_VIRTUAL ? code & 0xff : 0;
    description->flags = code & ISW_VIRTUAL ? 0 : KEYEVENTF_SCANCODE |
                         (code & ISW_EXTENDED ? KEYEVENTF_EXTENDEDKEY : 0);
    return ERROR_SUCCESS;
}

static DWORD send(INPUT *input) {
    if (!isw_input_desktop()) return ERROR_ACCESS_DENIED;
    SetLastError(ERROR_SUCCESS);
    if (SendInput(1, input, sizeof *input) == 1) return ERROR_SUCCESS;
    DWORD error = GetLastError();
    // UIPI is deliberately not bypassed; SendInput may not set last-error.
    return error ? error : ERROR_ACCESS_DENIED;
}

DWORD isw_send_key(uint32_t code, int down) {
    isw_key_description description;
    DWORD error = isw_describe_key(code, &description);
    if (error) return error;
    INPUT input = {0};
    input.type = INPUT_KEYBOARD;
    input.ki.wScan = (WORD)description.scan;
    input.ki.wVk = (WORD)description.virtual_key;
    input.ki.dwFlags = description.flags | (down ? 0 : KEYEVENTF_KEYUP);
    input.ki.dwExtraInfo = ISW_EXTRA_INFO;
    // PrintScreen is E0 37, not the fake-shift sequence used on a PS/2 wire.
    // Pause uses VK_PAUSE; sending an E0 45 would incorrectly produce NumLock.
    return send(&input);
}

DWORD isw_describe_button(uint32_t button, int down, uint32_t *out_flags, uint32_t *data) {
    static const DWORD flags[5][2] = {
        {MOUSEEVENTF_LEFTUP, MOUSEEVENTF_LEFTDOWN},
        {MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_RIGHTDOWN},
        {MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MIDDLEDOWN},
        {MOUSEEVENTF_XUP, MOUSEEVENTF_XDOWN},
        {MOUSEEVENTF_XUP, MOUSEEVENTF_XDOWN}
    };
    if (!out_flags || !data || button >= 5 || (down != 0 && down != 1)) return ERROR_INVALID_PARAMETER;
    *out_flags = flags[button][down];
    *data = button == 3 ? XBUTTON1 : button == 4 ? XBUTTON2 : 0;
    return ERROR_SUCCESS;
}

DWORD isw_send_button(uint32_t button, int down) {
    uint32_t flags, data;
    DWORD error = isw_describe_button(button, down, &flags, &data);
    if (error) return error;
    INPUT input = {0};
    input.type = INPUT_MOUSE;
    input.mi.dwFlags = flags;
    input.mi.mouseData = data;
    input.mi.dwExtraInfo = ISW_EXTRA_INFO;
    return send(&input);
}

DWORD isw_describe_scroll(uint32_t axis, int32_t delta, uint32_t *flags, uint32_t *data) {
    if (!flags || !data || axis > 1 || delta < -32767 || delta > 32767) return ERROR_INVALID_PARAMETER;
    *flags = axis ? MOUSEEVENTF_WHEEL : MOUSEEVENTF_HWHEEL;
    *data = (uint32_t)delta;
    return ERROR_SUCCESS;
}

DWORD isw_output_open(int keyboard, isw_output **out) {
    if (!out || (keyboard != 0 && keyboard != 1)) return ERROR_INVALID_PARAMETER;
    *out = NULL;
    isw_output *o = calloc(1, sizeof *o);
    if (!o) return ERROR_NOT_ENOUGH_MEMORY;
    DWORD error = isw_runtime_for_output(&o->runtime);
    if (error) { free(o); return error; }
    error = isw_runtime_check(o->runtime, 0);
    if (error) { isw_runtime_release(o->runtime); free(o); return error; }
    o->keyboard = keyboard;
    *out = o;
    return ERROR_SUCCESS;
}

DWORD isw_output_check(isw_output *o) {
    return o ? isw_runtime_check(o->runtime, 1) : ERROR_INVALID_PARAMETER;
}

static DWORD edge(isw_output *o, uint32_t code, int down, int keyboard) {
    if (!o || o->keyboard != keyboard || (down != 0 && down != 1)) return ERROR_INVALID_PARAMETER;
    if (keyboard) {
        isw_key_description description;
        DWORD error = isw_describe_key(code, &description);
        if (error) return error;
    } else if (code >= 5) return ERROR_INVALID_PARAMETER;
    DWORD error = isw_runtime_check(o->runtime, down);
    if (error) return error;
    unsigned char *local = keyboard ? &o->keys[code] : &o->buttons[code];
    volatile LONG *shared = keyboard ? &o->runtime->ledger->keys[code] : &o->runtime->ledger->buttons[code];
    if (down) {
        if (*local) return ERROR_SUCCESS;
        // Publish intent BEFORE injecting. If the parent dies inside SendInput,
        // recovery conservatively releases this key, including partial writes.
        LONG owners = InterlockedIncrement(shared);
        *local = 1;
        if (owners == 1) error = keyboard ? isw_send_key(code, 1) : isw_send_button(code, 1);
    } else {
        if (!*local) return ERROR_SUCCESS;
        LONG owners = InterlockedCompareExchange(shared, 0, 0);
        if (owners == 1) error = keyboard ? isw_send_key(code, 0) : isw_send_button(code, 0);
        if (!error) {
            InterlockedDecrement(shared);
            *local = 0;
        }
    }
    if (error) isw_runtime_revoke(o->runtime);
    return error;
}

DWORD isw_output_key(isw_output *o, uint32_t code, int down) { return edge(o, code, down, 1); }
DWORD isw_output_button(isw_output *o, uint32_t button, int down) { return edge(o, button, down, 0); }

void isw_repeat_settings(uint32_t *delay_ms, uint32_t *interval_ms) {
    DWORD delay, speed;
    FILTERKEYS filter = {0};
    filter.cbSize = sizeof filter;
    *delay_ms = *interval_ms = 0;
    if (!SystemParametersInfoW(SPI_GETFILTERKEYS, sizeof filter, &filter, 0) ||
        (filter.dwFlags & FKF_FILTERKEYSON) ||
        !SystemParametersInfoW(SPI_GETKEYBOARDDELAY, 0, &delay, 0) || delay > 3 ||
        !SystemParametersInfoW(SPI_GETKEYBOARDSPEED, 0, &speed, 0) || speed > 31) return;
    *delay_ms = 250 * (1 + delay);
    // The Windows speed range is approximately 2.5 to 30 repeats/sec.
    *interval_ms = 62000 / (155 + 55 * speed);
}

DWORD isw_output_repeat(isw_output *o, uint32_t code) {
    if (!o || !o->keyboard || code >= ISW_KEY_SLOTS || !o->keys[code])
        return ERROR_INVALID_PARAMETER;
    DWORD error = isw_output_check(o);
    if (!error) error = isw_send_key(code, 1);
    if (error) isw_runtime_revoke(o->runtime);
    return error;
}

static int bounded(int32_t n) { return n >= -32767 && n <= 32767; }

DWORD isw_output_motion(isw_output *o, int32_t x, int32_t y) {
    if (!o || o->keyboard || !bounded(x) || !bounded(y)) return ERROR_INVALID_PARAMETER;
    DWORD error = isw_output_check(o);
    if (error || (!x && !y)) return error;
    INPUT input = {0};
    input.type = INPUT_MOUSE;
    input.mi.dx = x;
    input.mi.dy = y;
    input.mi.dwFlags = MOUSEEVENTF_MOVE;
    input.mi.dwExtraInfo = ISW_EXTRA_INFO;
    error = send(&input);
    if (error) isw_runtime_revoke(o->runtime);
    return error;
}

DWORD isw_output_scroll(isw_output *o, int32_t x, int32_t y) {
    if (!o || o->keyboard || !bounded(x) || !bounded(y)) return ERROR_INVALID_PARAMETER;
    DWORD error = isw_output_check(o);
    if (error) return error;
    // Windows uses the protocol's units directly: 120 is one notch. Horizontal
    // and vertical wheel flags cannot share one mouseData field.
    for (unsigned axis = 0; axis < 2; ++axis) {
        int32_t delta = axis ? y : x;
        if (!delta) continue;
        INPUT input = {0};
        input.type = INPUT_MOUSE;
        uint32_t flags, data;
        error = isw_describe_scroll(axis, delta, &flags, &data);
        if (error) return error;
        input.mi.dwFlags = flags;
        input.mi.mouseData = data;
        input.mi.dwExtraInfo = ISW_EXTRA_INFO;
        error = isw_output_check(o);
        if (!error) error = send(&input);
        if (error) { isw_runtime_revoke(o->runtime); return error; }
    }
    return ERROR_SUCCESS;
}

void isw_output_close(isw_output *o) {
    if (!o) return;
    // If revoked, leave the ledger intact for the independent child. It must
    // first quiesce the parent, rather than racing parent and recovery packets.
    if (!isw_runtime_check(o->runtime, 0)) {
        if (o->keyboard) {
            for (uint32_t i = 1; i < ISW_KEY_SLOTS; ++i)
                if (o->keys[i] && edge(o, i, 0, 1)) break;
        } else {
            for (uint32_t i = 0; i < 5; ++i)
                if (o->buttons[i] && edge(o, i, 0, 0)) break;
        }
    }
    isw_runtime_release(o->runtime);
    free(o);
}

int isw_release_ledger(isw_ledger *ledger) {
    int complete = 1;
    for (uint32_t i = 1; i < ISW_KEY_SLOTS; ++i) {
        if (!InterlockedCompareExchange(&ledger->keys[i], 0, 0)) continue;
        if (!isw_desktop_active(ledger->session_id)) return 0;
        if (!isw_send_key(i, 0)) InterlockedExchange(&ledger->keys[i], 0);
        else complete = 0;
    }
    for (uint32_t i = 0; i < 5; ++i) {
        if (!InterlockedCompareExchange(&ledger->buttons[i], 0, 0)) continue;
        if (!isw_desktop_active(ledger->session_id)) return 0;
        if (!isw_send_button(i, 0)) InterlockedExchange(&ledger->buttons[i], 0);
        else complete = 0;
    }
    return complete;
}
