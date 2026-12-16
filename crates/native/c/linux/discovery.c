#include "inputshare.h"
#include <errno.h>
#include <fcntl.h>
#include <libudev.h>
#include <libevdev/libevdev.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int copy(char *dst, size_t len, const char *src) {
    if (!src || strlen(src) >= len) return 0;
    memcpy(dst, src, strlen(src) + 1);
    return 1;
}

static int prop(struct udev_device *d, const char *key, const char *value) {
    const char *s = udev_device_get_property_value(d, key);
    return s && !strcmp(s, value);
}

static uint32_t bus(struct udev_device *d, struct udev_device *input) {
    const char *bus_id = udev_device_get_sysattr_value(input, "id/bustype");
    unsigned long id = bus_id ? strtoul(bus_id, NULL, 16) : 0;
    if (prop(d, "ID_BUS", "bluetooth") || id == BUS_BLUETOOTH) return IS_BLUETOOTH;
    if (id == BUS_I8042 || id == BUS_I2C || id == BUS_SPI || id == BUS_ADB) return IS_INTERNAL;
    if (prop(d, "ID_INPUT_TOUCHPAD_INTEGRATION", "internal") ||
        prop(d, "ID_INPUT_KEYBOARD_INTEGRATION", "internal") ||
        prop(d, "ID_BUS", "i2c") || prop(d, "ID_BUS", "spi") ||
        prop(d, "ID_BUS", "i8042") || prop(d, "ID_BUS", "serio"))
        return IS_INTERNAL;
    struct udev_device *usb = udev_device_get_parent_with_subsystem_devtype(d, "usb", "usb_device");
    if (usb) {
        const char *removable = udev_device_get_sysattr_value(usb, "removable");
        if (removable && !strcmp(removable, "fixed")) return IS_INTERNAL;
        return IS_USB;
    }
    return prop(d, "ID_BUS", "usb") || id == BUS_USB ? IS_USB : 0;
}

static int supports(struct libevdev *dev, uint32_t kind) {
    switch (kind) {
    case IS_KEYBOARD:
        return libevdev_has_event_code(dev, EV_KEY, KEY_A) &&
               libevdev_has_event_code(dev, EV_KEY, KEY_ENTER);
    case IS_MOUSE:
        return libevdev_has_event_code(dev, EV_REL, REL_X) &&
               libevdev_has_event_code(dev, EV_REL, REL_Y) &&
               libevdev_has_event_code(dev, EV_KEY, BTN_LEFT);
    case IS_TRACKPAD:
        return libevdev_has_event_code(dev, EV_ABS, ABS_X) ||
               libevdev_has_event_code(dev, EV_ABS, ABS_MT_POSITION_X);
    default:
        return 0;
    }
}

static int describe(struct udev_device *d, is_device *out, const char *probe_seat) {
    const char *path = udev_device_get_syspath(d);
    const char *devpath = udev_device_get_devpath(d);
    if (!devpath || !strncmp(devpath, "/devices/virtual/input/", 23) ||
        prop(d, "ID_INPUT_TOUCHSCREEN", "1") || prop(d, "ID_INPUT_TABLET", "1") ||
        prop(d, "ID_INPUT_JOYSTICK", "1")) return 0;
    int keyboard = prop(d, "ID_INPUT_KEYBOARD", "1");
    int pad = prop(d, "ID_INPUT_TOUCHPAD", "1");
    int mouse = prop(d, "ID_INPUT_MOUSE", "1");
    if (!(keyboard || pad || mouse)) return 0;
    struct udev_device *input = udev_device_get_parent_with_subsystem_devtype(d, "input", NULL);
    struct udev_device *group = udev_device_get_parent_with_subsystem_devtype(d, "hid", NULL);
    if (!group) group = udev_device_get_parent_with_subsystem_devtype(d, "serio", NULL);
    const char *seat = udev_device_get_property_value(d, "ID_SEAT");
    if (probe_seat && strcmp(probe_seat, seat ? seat : "seat0")) return 0;
    if (!input || !copy(out->path, sizeof out->path, path) ||
        !copy(out->node, sizeof out->node, udev_device_get_devnode(d)) ||
        !copy(out->seat, sizeof out->seat, seat ? seat : "seat0") ||
        !copy(out->group, sizeof out->group, udev_device_get_syspath(group ? group : input)))
        return 0;
    copy(out->name, sizeof out->name, udev_device_get_sysattr_value(input, "name"));
    // eventN, inputN and the HID instance suffix can all change on reboot.
    int strong = 1;
    const char *key = udev_device_get_sysattr_value(input, "uniq");
    if (!key || !*key) key = udev_device_get_property_value(d, "ID_SERIAL_SHORT");
    if (!key || !*key) { strong = 0; key = udev_device_get_property_value(d, "ID_PATH"); }
    if (!key || !*key) { strong = 0; key = udev_device_get_sysattr_value(input, "phys"); }
    copy(out->attachment, sizeof out->attachment, key);
    out->strong_key = (key && *key && strong) ? 1 : 0;
    out->kind = pad ? IS_TRACKPAD : keyboard ? IS_KEYBOARD : IS_MOUSE;
    out->bus = bus(d, input);
    if (keyboard && (mouse || pad)) {
        out->access = IS_UNSUPPORTED;
        return 1;
    }
    out->access = IS_RESTRICTED;
    if (!probe_seat) return 1;
    int fd = open(out->node, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return 1;
    struct libevdev *dev = NULL;
    if (libevdev_new_from_fd(fd, &dev) == 0) {
        out->access = supports(dev, out->kind) ? IS_AVAILABLE : IS_UNSUPPORTED;
        libevdev_free(dev);
    }
    close(fd);
    return 1;
}

int is_enumerate(is_device *devices, uint32_t capacity, const char *probe_seat) {
    struct udev *udev = udev_new();
    if (!udev) return -ENOMEM;
    struct udev_enumerate *list = udev_enumerate_new(udev);
    int rc = -ENOMEM;
    if (!list) goto done;
    if ((rc = udev_enumerate_add_match_subsystem(list, "input")) < 0 ||
        (rc = udev_enumerate_add_match_sysname(list, "event*")) < 0 ||
        (rc = udev_enumerate_scan_devices(list)) < 0) goto done;
    rc = 0;
    struct udev_list_entry *entry;
    udev_list_entry_foreach(entry, udev_enumerate_get_list_entry(list)) {
        struct udev_device *d = udev_device_new_from_syspath(udev, udev_list_entry_get_name(entry));
        if (!d) continue;
        is_device desc = {0};
        int valid = describe(d, &desc, probe_seat);
        udev_device_unref(d);
        if (!valid) continue;
        if ((uint32_t)rc >= capacity) { rc = -EOVERFLOW; break; }
        devices[rc++] = desc;
    }
done:
    udev_enumerate_unref(list);
    udev_unref(udev);
    return rc;
}

struct is_monitor {
    struct udev *udev;
    struct udev_monitor *monitor;
};

void is_monitor_close(is_monitor *m) {
    if (!m) return;
    udev_monitor_unref(m->monitor);
    udev_unref(m->udev);
    free(m);
}

int is_monitor_open(is_monitor **out) {
    is_monitor *m = calloc(1, sizeof *m);
    if (!m) return -ENOMEM;
    m->udev = udev_new();
    if (m->udev) m->monitor = udev_monitor_new_from_netlink(m->udev, "udev");
    int rc = -ENODEV;
    if (!m->monitor ||
        (rc = udev_monitor_filter_add_match_subsystem_devtype(m->monitor, "input", NULL)) < 0 ||
        (rc = udev_monitor_enable_receiving(m->monitor)) < 0) {
        is_monitor_close(m);
        return rc;
    }
    *out = m;
    return 0;
}

int is_monitor_fd(is_monitor *m) {
    return udev_monitor_get_fd(m->monitor);
}

int is_monitor_drain(is_monitor *m) {
    int changed = 0;
    for (;;) {
        errno = 0;
        struct udev_device *d = udev_monitor_receive_device(m->monitor);
        if (!d) return errno == EAGAIN || !errno ? changed : -errno;
        const char *path = udev_device_get_devpath(d);
        if (path && strncmp(path, "/devices/virtual/input/", 23)) changed = 1;
        udev_device_unref(d);
    }
}
