#include "inputshare.h"
#include <errno.h>
#include <libevdev/libevdev.h>
#include <libevdev/libevdev-uinput.h>
#include <stdlib.h>

struct is_output {
    struct libevdev_uinput *device;
};

int is_output_open(int keyboard, const uint16_t *codes, uint32_t count, is_output **out) {
    struct libevdev *d = libevdev_new();
    if (!d) return -ENOMEM;
    libevdev_set_name(d, keyboard ? "InputShare Keyboard" : "InputShare Pointer");
    libevdev_set_id_bustype(d, BUS_VIRTUAL);
    libevdev_set_id_vendor(d, 0x1);
    libevdev_set_id_product(d, keyboard ? 1 : 2);
    int rc;
    for (uint32_t i = 0; i < count; i++) {
        rc = libevdev_enable_event_code(d, EV_KEY, codes[i], NULL);
        if (rc < 0) goto done;
    }
    if (keyboard) {
        rc = libevdev_enable_event_type(d, EV_REP);
        if (rc < 0) goto done;
    } else {
        const int axes[] = { REL_X, REL_Y, REL_WHEEL, REL_HWHEEL, REL_WHEEL_HI_RES, REL_HWHEEL_HI_RES };
        for (size_t i = 0; i < sizeof axes / sizeof axes[0]; ++i) {
            rc = libevdev_enable_event_code(d, EV_REL, axes[i], NULL);
            if (rc < 0) goto done;
        }
    }
    is_output *result = calloc(1, sizeof *result);
    if (!result) { rc = -ENOMEM; goto done; }
    rc = libevdev_uinput_create_from_device(d, LIBEVDEV_UINPUT_OPEN_MANAGED, &result->device);
    if (rc < 0) free(result);
    else *out = result;
done:
    libevdev_free(d);
    return rc;
}

int is_output_write(is_output *out, uint16_t type, uint16_t code, int32_t value) {
    return libevdev_uinput_write_event(out->device, type, code, value);
}

void is_output_close(is_output *out) {
    if (!out) return;
    libevdev_uinput_destroy(out->device);
    free(out);
}
