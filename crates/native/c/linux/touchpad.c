#include "capture.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

// A separate open would be excluded by the grab. Share the file description.
static int open_pad(const char *path, int flags, void *data) {
    (void)path;
    (void)flags;
    is_capture *c = data;
    int fd = fcntl(c->fd, F_DUPFD_CLOEXEC, 3);
    return fd < 0 ? -errno : fd;
}

static void close_pad(int fd, void *data) {
    (void)data;
    close(fd);
}

int is_pad_open(is_capture *c, const char *node) {
    static const struct libinput_interface interface = {
        .open_restricted = open_pad,
        .close_restricted = close_pad,
    };
    c->pad = libinput_path_create_context(&interface, c);
    if (!c->pad) return -ENOMEM;
    struct libinput_device *d = libinput_path_add_device(c->pad, node);
    if (!d || !libinput_device_has_capability(d, LIBINPUT_DEVICE_CAP_POINTER)) return -ENODEV;
    if (libinput_device_config_tap_get_finger_count(d))
        libinput_device_config_tap_set_enabled(d, LIBINPUT_CONFIG_TAP_ENABLED);
    if (libinput_device_config_scroll_get_methods(d) & LIBINPUT_CONFIG_SCROLL_2FG)
        libinput_device_config_scroll_set_method(d, LIBINPUT_CONFIG_SCROLL_2FG);
    return 0;
}

static double scroll(struct libinput_event_pointer *p, enum libinput_pointer_axis axis) {
    return libinput_event_pointer_has_axis(p, axis) ?
        libinput_event_pointer_get_scroll_value(p, axis) : 0;
}

int is_pad_read(struct libinput *pad, is_event *events, uint32_t capacity) {
    int rc = libinput_dispatch(pad);
    if (rc < 0) return rc;
    uint32_t n = 0;
    struct libinput_event *event;
    while (n < capacity && (event = libinput_get_event(pad))) {
        enum libinput_event_type type = libinput_event_get_type(event);
        if (type == LIBINPUT_EVENT_DEVICE_REMOVED) {
            libinput_event_destroy(event);
            return -ENODEV;
        }
        if (type == LIBINPUT_EVENT_POINTER_MOTION ||
            type == LIBINPUT_EVENT_POINTER_BUTTON ||
            type == LIBINPUT_EVENT_POINTER_SCROLL_FINGER ||
            type == LIBINPUT_EVENT_POINTER_SCROLL_CONTINUOUS) {
            struct libinput_event_pointer *p = libinput_event_get_pointer_event(event);
            if (type == LIBINPUT_EVENT_POINTER_MOTION)
                events[n++] = (is_event){ IS_MOTION, 0, libinput_event_pointer_get_dx(p),
                                          libinput_event_pointer_get_dy(p) };
            else if (type == LIBINPUT_EVENT_POINTER_BUTTON)
                events[n++] = (is_event){ IS_KEY, libinput_event_pointer_get_button(p),
                                          libinput_event_pointer_get_button_state(p), 0 };
            else
                events[n++] = (is_event){ IS_SCROLL, 0,
                    scroll(p, LIBINPUT_POINTER_AXIS_SCROLL_HORIZONTAL),
                    -scroll(p, LIBINPUT_POINTER_AXIS_SCROLL_VERTICAL) };
        }
        libinput_event_destroy(event);
    }
    return (int)n;
}
