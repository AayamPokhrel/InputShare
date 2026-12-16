#ifndef INPUTSHARE_H
#define INPUTSHARE_H

#include <stdint.h>

enum { IS_KEYBOARD = 1, IS_MOUSE, IS_TRACKPAD };
enum { IS_INTERNAL = 1, IS_USB, IS_BLUETOOTH };
enum { IS_AVAILABLE = 0, IS_RESTRICTED, IS_UNSUPPORTED };

typedef struct {
    char path[512], node[256], group[512], name[256], seat[64], attachment[512];
    uint32_t kind, bus, access, strong_key;
} is_device;

typedef struct {
    uint32_t type, code;
    double x, y;
} is_event;

enum { IS_KEY = 1, IS_REL, IS_MOTION, IS_SCROLL, IS_SYNC };

typedef struct is_monitor is_monitor;
typedef struct is_session is_session;
typedef struct is_capture is_capture;
typedef struct is_output is_output;

int is_enumerate(is_device *devices, uint32_t capacity, const char *probe_seat);
int is_monitor_open(is_monitor **out);
int is_monitor_fd(is_monitor *monitor);
int is_monitor_drain(is_monitor *monitor);
void is_monitor_close(is_monitor *monitor);

int is_session_open(uint32_t uid, is_session **out);
const char *is_session_seat(is_session *session);
int is_session_fd(is_session *session);
int is_session_check(is_session *session);
int is_session_watchdog(is_session *session, uint64_t deadline_ms);
void is_session_close(is_session *session);
int is_login_session_id(uint32_t uid, char *out, uint32_t capacity);
int is_login_session_ready(uint32_t uid, const char *expected_id);

int is_hotkey_open(const is_device *device);
int is_hotkey_pressed(int fd);
int is_capture_open(const is_device *device, is_capture **out);
int is_capture_fd(is_capture *capture);
int is_capture_read(is_capture *capture, is_event *events, uint32_t capacity);
void is_capture_close(is_capture *capture);

int is_output_open(int keyboard, const uint16_t *codes, uint32_t count, is_output **out);
int is_output_write(is_output *output, uint16_t type, uint16_t code, int32_t value);
void is_output_close(is_output *output);

#endif
