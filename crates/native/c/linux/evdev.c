#include "capture.h"
#include <errno.h>
#include <fcntl.h>
#include <libudev.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

// Event node numbers can be reused between discovery and a route request.
static int open_current(const is_device *device) {
    int fd = open(device->node, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return -errno;
    struct stat st;
    int valid = 0;
    struct udev *udev = udev_new();
    if (udev && fstat(fd, &st) == 0 && S_ISCHR(st.st_mode)) {
        struct udev_device *d = udev_device_new_from_devnum(udev, 'c', st.st_rdev);
        if (d) {
            const char *path = udev_device_get_syspath(d);
            valid = path && !strcmp(path, device->path);
            udev_device_unref(d);
        }
    }
    udev_unref(udev);
    if (valid) return fd;
    close(fd);
    return -ENODEV;
}

#define KEY_BYTES ((KEY_CNT + 7) / 8)
static int down(const unsigned char *keys, unsigned int code) {
    return !!(keys[code / 8] & (1u << (code % 8)));
}

static int chord(const unsigned char *keys) {
    return (down(keys, KEY_LEFTCTRL) || down(keys, KEY_RIGHTCTRL)) &&
           (down(keys, KEY_LEFTALT) || down(keys, KEY_RIGHTALT)) && down(keys, KEY_ESC);
}

int is_hotkey_open(const is_device *device) {
    if (device->kind != IS_KEYBOARD) return -EINVAL;
    int fd = open_current(device);
    if (fd < 0) return fd;
    unsigned char keys[KEY_BYTES] = {0};
    if (ioctl(fd, EVIOCGBIT(EV_KEY, sizeof keys), keys) < 0 || !chord(keys)) {
        close(fd);
        return -ENOTSUP;
    }
    return fd;
}

// Check only the chord. Unrouted keyboards never need their event stream read.
int is_hotkey_pressed(int fd) {
    unsigned char keys[KEY_BYTES] = {0};
    if (ioctl(fd, EVIOCGKEY(sizeof keys), keys) < 0) return -errno;
    return chord(keys);
}

static int neutral(int fd) {
    unsigned char keys[KEY_BYTES] = {0};
    if (ioctl(fd, EVIOCGKEY(sizeof keys), keys) < 0) return -errno;
    for (size_t i = 0; i < sizeof keys; ++i)
        if (keys[i]) return -EBUSY;
    return 0;
}

void is_capture_close(is_capture *c) {
    if (!c) return;
    if (c->pad) libinput_unref(c->pad);
    if (c->dev) libevdev_free(c->dev);
    if (c->fd >= 0) close(c->fd); // Last close releases EVIOCGRAB.
    free(c);
}

int is_capture_open(const is_device *device, is_capture **out) {
    is_capture *c = calloc(1, sizeof *c);
    if (!c) return -ENOMEM;
    c->fd = open_current(device);
    int rc = c->fd;
    if (rc < 0 || (rc = neutral(c->fd)) < 0) goto fail;
    if (ioctl(c->fd, EVIOCGRAB, 1) < 0) {
        rc = -errno;
        goto fail;
    }
    if ((rc = neutral(c->fd)) < 0) goto fail;
    if (device->kind == IS_TRACKPAD) rc = is_pad_open(c, device->node);
    else rc = libevdev_new_from_fd(c->fd, &c->dev);
    if (rc < 0) goto fail;
    *out = c;
    return 0;
fail:
    is_capture_close(c);
    return rc;
}

int is_capture_fd(is_capture *c) {
    return c->pad ? libinput_get_fd(c->pad) : c->fd;
}

int is_capture_read(is_capture *c, is_event *events, uint32_t capacity) {
    if (c->pad) return is_pad_read(c->pad, events, capacity);
    uint32_t n = 0;
    while (n < capacity) {
        struct input_event ev;
        int rc = libevdev_next_event(c->dev, LIBEVDEV_READ_FLAG_NORMAL, &ev);
        if (rc == -EAGAIN) break;
        if (rc == LIBEVDEV_READ_STATUS_SYNC) return -EOVERFLOW;
        if (rc < 0) return rc;
        is_event e = { .code = ev.code, .x = ev.value };
        if (ev.type == EV_KEY && ev.value != 2) e.type = IS_KEY;
        else if (ev.type == EV_REL) {
            if ((ev.code == REL_WHEEL && libevdev_has_event_code(c->dev, EV_REL, REL_WHEEL_HI_RES)) ||
                (ev.code == REL_HWHEEL && libevdev_has_event_code(c->dev, EV_REL, REL_HWHEEL_HI_RES)))
                continue;
            e.type = IS_REL;
        } else if (ev.type == EV_SYN && ev.code == SYN_REPORT) e.type = IS_SYNC;
        else continue;
        events[n++] = e;
    }
    return (int)n;
}
