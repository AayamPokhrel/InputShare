#include "inputshare_windows.h"
#include <stdlib.h>

// USB keyboard-page usages -> Windows set-1 scans. Bit 8 is E0; bit 9
// selects a virtual-key-only packet (Pause cannot be expressed as an E1
// KEYEVENTF_SCANCODE packet). No layout-dependent character translation.
static const uint16_t key_codes[232] = {
    [4]=0x1e, [5]=0x30, [6]=0x2e, [7]=0x20, [8]=0x12, [9]=0x21,
    [10]=0x22, [11]=0x23, [12]=0x17, [13]=0x24, [14]=0x25, [15]=0x26,
    [16]=0x32, [17]=0x31, [18]=0x18, [19]=0x19, [20]=0x10, [21]=0x13,
    [22]=0x1f, [23]=0x14, [24]=0x16, [25]=0x2f, [26]=0x11, [27]=0x2d,
    [28]=0x15, [29]=0x2c, [30]=0x02, [31]=0x03, [32]=0x04, [33]=0x05,
    [34]=0x06, [35]=0x07, [36]=0x08, [37]=0x09, [38]=0x0a, [39]=0x0b,
    [40]=0x1c, [41]=0x01, [42]=0x0e, [43]=0x0f, [44]=0x39,
    [45]=0x0c, [46]=0x0d, [47]=0x1a, [48]=0x1b, [49]=0x2b, [50]=0x2b,
    [51]=0x27, [52]=0x28, [53]=0x29, [54]=0x33, [55]=0x34, [56]=0x35,
    [57]=0x3a, [58]=0x3b, [59]=0x3c, [60]=0x3d, [61]=0x3e, [62]=0x3f,
    [63]=0x40, [64]=0x41, [65]=0x42, [66]=0x43, [67]=0x44, [68]=0x57,
    [69]=0x58, [70]=0x137, [71]=0x46, [72]=ISW_VIRTUAL | VK_PAUSE,
    [73]=0x152, [74]=0x147, [75]=0x149, [76]=0x153, [77]=0x14f,
    [78]=0x151, [79]=0x14d, [80]=0x14b, [81]=0x150, [82]=0x148,
    [83]=0x145, [84]=0x135, [85]=0x37, [86]=0x4a, [87]=0x4e, [88]=0x11c,
    [89]=0x4f, [90]=0x50, [91]=0x51, [92]=0x4b, [93]=0x4c, [94]=0x4d,
    [95]=0x47, [96]=0x48, [97]=0x49, [98]=0x52, [99]=0x53, [100]=0x56,
    [101]=0x15d, [103]=0x59,
    [104]=0x64, [105]=0x65, [106]=0x66, [107]=0x67, [108]=0x68,
    [109]=0x69, [110]=0x6a, [111]=0x6b, [112]=0x6c, [113]=0x6d,
    [114]=0x6e, [115]=0x76, [133]=0x7e,
    [135]=0x73, [136]=0x70, [137]=0x7d, [138]=0x79, [139]=0x7b, [140]=0x7e,
    [144]=ISW_VIRTUAL | VK_HANGUL, [145]=ISW_VIRTUAL | VK_HANJA,
    [146]=0x78, [147]=0x77, [148]=0x29,
    [224]=0x1d, [225]=0x2a, [226]=0x38, [227]=0x15b,
    [228]=0x11d, [229]=0x36, [230]=0x138, [231]=0x15c
};

uint32_t isw_key_code(uint32_t usage) {
    return usage < sizeof key_codes / sizeof key_codes[0] ? key_codes[usage] : 0;
}

DWORD isw_describe_key(uint32_t code, isw_key_description *description) {
    if (!description || !code || code >= ISW_KEY_SLOTS) return ERROR_INVALID_PARAMETER;
    int valid = 0;
    for (unsigned i = 0; i < sizeof key_codes / sizeof key_codes[0]; ++i)
        if (key_codes[i] == code) { valid = 1; break; }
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
