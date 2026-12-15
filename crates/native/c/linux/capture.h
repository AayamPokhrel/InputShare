#ifndef IS_CAPTURE_H
#define IS_CAPTURE_H

#include "inputshare.h"
#include <libevdev/libevdev.h>
#include <libinput.h>

struct is_capture {
    int fd;
    struct libevdev *dev;
    struct libinput *pad;
};

int is_pad_open(is_capture *capture, const char *node);
int is_pad_read(struct libinput *pad, is_event *events, uint32_t capacity);

#endif
