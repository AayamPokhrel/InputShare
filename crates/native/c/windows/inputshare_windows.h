#ifndef INPUTSHARE_WINDOWS_H
#define INPUTSHARE_WINDOWS_H

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <stdint.h>
#include "inputshare.h"
#include "keycodes.h"

// isw_* returns a Win32 error code (zero on success). No HANDLE is public.
// Only the parent runtime's owning thread may mutate the ledger or inject.
#define ISW_KEY_SLOTS 768
#define ISW_MAGIC 0x49535731UL
#define ISW_MAX_LEASE_MS 30000ULL
#define ISW_RUNNING 1
#define ISW_REVOKED 2
#define ISW_SHUTDOWN 3
#define ISW_EXTRA_INFO ((ULONG_PTR)0x49534852UL)

typedef struct {
    DWORD magic, size, parent_id, session_id;
    volatile LONG state;
    __declspec(align(8)) volatile LONG64 deadline;
    volatile LONG keys[ISW_KEY_SLOTS];
    volatile LONG buttons[5];
} isw_ledger;

typedef struct {
    HWND window;
    HDEVNOTIFY hid_notification, keyboard_notification, mouse_notification;
    HPOWERNOTIFY power_notification;
    DWORD thread_id, session_id;
    int wts_registered, hotkey_registered;
    int changed, stopped, pressed;
    struct isw_runtime *runtime;
} isw_window;

typedef struct isw_runtime {
    unsigned refs, sessions;
    uint64_t next_session_check;
    isw_window notifications;
    HANDLE mapping, wake, ready, parent, child;
    isw_ledger *ledger;
} isw_runtime;

typedef struct isw_session { isw_runtime *runtime; } isw_session;
typedef struct isw_monitor { isw_window notifications; } isw_monitor;
typedef struct isw_output {
    isw_runtime *runtime;
    int keyboard;
    unsigned char keys[ISW_KEY_SLOTS], buttons[5];
} isw_output;

typedef struct {
    uint32_t scan, virtual_key, flags;
} isw_key_description;

typedef struct {
    char token[640], name[256], instance_id[512];
    uint32_t kind, bus, boot_kind, internal_usb, driver_available;
} isw_device;

typedef struct isw_capture isw_capture;

DWORD isw_enumerate(isw_device *nodes, uint32_t capacity, uint32_t *count);
DWORD isw_monitor_open(isw_monitor **out);
DWORD isw_monitor_changed(isw_monitor *monitor, int *changed);
DWORD isw_monitor_wait(isw_monitor *monitor, uint32_t timeout_ms);
void isw_monitor_close(isw_monitor *monitor);
DWORD isw_session_open(uint32_t ignored, isw_session **out);
DWORD isw_session_check(isw_session *session);
DWORD isw_session_watchdog(isw_session *session, uint64_t deadline_ms);
int isw_session_can_receive(isw_session *session);
DWORD isw_session_wait(isw_session *session, uint32_t timeout_ms);
void isw_session_close(isw_session *session);
uint64_t isw_now_ms(void);
uint32_t isw_key_code(uint32_t usage);
DWORD isw_describe_key(uint32_t code, isw_key_description *description);
DWORD isw_describe_button(uint32_t button, int down, uint32_t *flags, uint32_t *data);
DWORD isw_describe_scroll(uint32_t axis, int32_t delta, uint32_t *flags, uint32_t *data);
DWORD isw_output_open(int keyboard, isw_output **out);
DWORD isw_output_check(isw_output *output);
DWORD isw_output_key(isw_output *output, uint32_t code, int down);
void isw_repeat_settings(uint32_t *delay_ms, uint32_t *interval_ms);
DWORD isw_output_repeat(isw_output *output, uint32_t code);
DWORD isw_output_button(isw_output *output, uint32_t button, int down);
DWORD isw_output_motion(isw_output *output, int32_t x, int32_t y);
DWORD isw_output_scroll(isw_output *output, int32_t x, int32_t y);
void isw_output_close(isw_output *output);
DWORD isw_supervise(void);
uint32_t isw_scancode_to_usage(uint32_t make_code, uint32_t flags);
DWORD isw_capture_open(const char *instance_id, uint32_t kind, uint32_t lease_ms, isw_capture **out);
DWORD isw_capture_renew(isw_capture *capture, uint32_t lease_ms);
DWORD isw_capture_read(isw_capture *capture, void *batch, uint32_t capacity, uint32_t *count, uint32_t *flags);
void isw_capture_cancel(isw_capture *capture);
void isw_capture_close(isw_capture *capture);

DWORD isw_window_open(isw_window *window, int hotkey, isw_runtime *runtime);
void isw_window_close(isw_window *window);
DWORD isw_pump(DWORD thread_id, uint32_t timeout_ms);
int isw_desktop_active(DWORD session_id);
int isw_input_desktop(void);
DWORD isw_runtime_acquire(isw_runtime **out);
DWORD isw_runtime_for_output(isw_runtime **out);
void isw_runtime_release(isw_runtime *runtime);
void isw_runtime_revoke(isw_runtime *runtime);
DWORD isw_runtime_check(isw_runtime *runtime, int require_lease);
DWORD isw_supervisor_start(isw_runtime *runtime);
void isw_supervisor_close(isw_runtime *runtime);
int isw_release_ledger(isw_ledger *ledger);
DWORD isw_send_key(uint32_t code, int down);
DWORD isw_send_button(uint32_t button, int down);

#endif
