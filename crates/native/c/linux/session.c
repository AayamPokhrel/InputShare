#include "inputshare.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <systemd/sd-bus.h>
#include <systemd/sd-login.h>

#define LOGIN "org.freedesktop.login1"
#define MANAGER "/org/freedesktop/login1"

struct is_session {
    char *id, *seat, *path;
    sd_bus *bus;
    timer_t watchdog;
    int armed, stopped;
};

// This deadline also applies when the entire helper is stopped or wedged.
// Process exit closes evdev grabs and destroys the uinput devices.
int is_session_watchdog(is_session *s, uint64_t deadline_ms) {
    if (!s->armed) {
        struct sigevent signal = { .sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGKILL };
        if (timer_create(CLOCK_BOOTTIME, &signal, &s->watchdog) < 0) return -errno;
        s->armed = 1;
    }
    struct itimerspec timer = { .it_value = {
        .tv_sec = deadline_ms / 1000,
        .tv_nsec = (deadline_ms % 1000) * 1000000
    }};
    return timer_settime(s->watchdog, TIMER_ABSTIME, &timer, NULL) < 0 ? -errno : 0;
}

void is_session_close(is_session *s) {
    if (!s) return;
    if (s->armed) timer_delete(s->watchdog);
    sd_bus_unref(s->bus);
    free(s->path);
    free(s->seat);
    free(s->id);
    free(s);
}

const char *is_session_seat(is_session *s) {
    return s->seat;
}

int is_session_fd(is_session *s) {
    return sd_bus_get_fd(s->bus);
}

static int stop_signal(sd_bus_message *msg, void *data, sd_bus_error *error) {
    (void)msg;
    (void)error;
    is_session *s = data;
    s->stopped = 1;
    return 0;
}

int is_session_check(is_session *s) {
    int locked, sleeping, rc;
    do {
        rc = sd_bus_process(s->bus, NULL);
    } while (rc > 0 && !s->stopped);
    if (rc < 0 || s->stopped || sd_session_is_active(s->id) <= 0 ||
        sd_bus_get_property_trivial(s->bus, LOGIN, s->path, LOGIN ".Session",
                                    "LockedHint", NULL, 'b', &locked) < 0 || locked ||
        sd_bus_get_property_trivial(s->bus, LOGIN, MANAGER, LOGIN ".Manager",
                                    "PreparingForSleep", NULL, 'b', &sleeping) < 0 || sleeping)
        return -EACCES;
    return 0;
}

int is_session_open(uint32_t uid, is_session **out) {
    is_session *s = calloc(1, sizeof *s);
    if (!s) return -ENOMEM;
    int rc = -EACCES;
    sd_bus_message *reply = NULL;
    const char *path;
    char *type = NULL;
    if (sd_uid_get_display(uid, &s->id) < 0 ||
        sd_session_get_type(s->id, &type) < 0 ||
        (strcmp(type, "wayland") && strcmp(type, "x11")) ||
        sd_session_is_remote(s->id) != 0 ||
        sd_session_get_seat(s->id, &s->seat) < 0 ||
        sd_bus_open_system(&s->bus) < 0 ||
        sd_bus_set_method_call_timeout(s->bus, 200000) < 0 ||
        sd_bus_call_method(s->bus, LOGIN, MANAGER, LOGIN ".Manager", "GetSession",
                           NULL, &reply, "s", s->id) < 0 ||
        sd_bus_message_read(reply, "o", &path) <= 0 ||
        !(s->path = strdup(path)) ||
        sd_bus_match_signal(s->bus, NULL, LOGIN, MANAGER, LOGIN ".Manager",
                            "PrepareForSleep", stop_signal, s) < 0 ||
        sd_bus_match_signal(s->bus, NULL, LOGIN, path, LOGIN ".Session",
                            "Lock", stop_signal, s) < 0 ||
        sd_bus_match_signal(s->bus, NULL, LOGIN, path, "org.freedesktop.DBus.Properties",
                            "PropertiesChanged", NULL, NULL) < 0) goto done;
    rc = is_session_check(s);
done:
    sd_bus_message_unref(reply);
    free(type);
    if (rc < 0) is_session_close(s);
    else *out = s;
    return rc;
}

int is_login_session_id(uint32_t uid, char *out, uint32_t capacity) {
    if (!out || capacity < 2) return -EINVAL;
    char *id = NULL;
    int rc = sd_uid_get_display(uid, &id);
    if (rc < 0 || !id) {
        free(id);
        return rc < 0 ? rc : -ENOENT;
    }
    size_t len = strlen(id);
    if (len >= capacity) {
        free(id);
        return -ENAMETOOLONG;
    }
    memcpy(out, id, len + 1);
    free(id);
    return 0;
}

int is_login_session_ready(uint32_t uid, const char *expected_id) {
    if (!expected_id || !*expected_id) return -EINVAL;
    char *id = NULL;
    char *type = NULL;
    sd_bus *bus = NULL;
    sd_bus_message *reply = NULL;
    int rc = -EACCES;
    int locked = 1, sleeping = 1;
    const char *path = NULL;
    if (sd_uid_get_display(uid, &id) < 0 || !id || strcmp(id, expected_id) != 0) goto done;
    if (sd_session_get_type(id, &type) < 0 || !type ||
        (strcmp(type, "wayland") && strcmp(type, "x11")) ||
        sd_session_is_remote(id) != 0 ||
        sd_session_is_active(id) <= 0) goto done;
    if (sd_bus_open_system(&bus) < 0 ||
        sd_bus_set_method_call_timeout(bus, 200000) < 0 ||
        sd_bus_call_method(bus, LOGIN, MANAGER, LOGIN ".Manager", "GetSession",
                           NULL, &reply, "s", id) < 0 ||
        sd_bus_message_read(reply, "o", &path) <= 0) goto done;
    if (sd_bus_get_property_trivial(bus, LOGIN, path, LOGIN ".Session",
                                    "LockedHint", NULL, 'b', &locked) < 0 || locked ||
        sd_bus_get_property_trivial(bus, LOGIN, MANAGER, LOGIN ".Manager",
                                    "PreparingForSleep", NULL, 'b', &sleeping) < 0 || sleeping)
        goto done;
    rc = 0;
done:
    if (reply) sd_bus_message_unref(reply);
    if (bus) sd_bus_unref(bus);
    free(type);
    free(id);
    return rc;
}
