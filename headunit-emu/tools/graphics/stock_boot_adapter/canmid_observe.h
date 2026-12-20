/* Private emulator only. The file contains fixed identifiers and status
 * categories. Neither the reader nor the writer handles any guest payload. */
#ifndef GR86_CANMID_OBSERVE_H
#define GR86_CANMID_OBSERVE_H

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include "sc_observe.h"

#define CANMID_EVENTS_FILE "/dev/shmem/gr86_canmid_events"
#define CANMID_INIT_LIMIT 8

enum canmid_event_type {
    CANMID_BINDINGS, CANMID_INIT_ENTER, CANMID_INIT,
    CANMID_CORE, CANMID_FAILURE_INIT, CANMID_PDM, CANMID_POWER,
    CANMID_EXFM_ENTER, CANMID_EXFM_INIT, CANMID_EXFM_REGISTER, CANMID_EXFM_GET,
    CANMID_TIMER_INIT, CANMID_TIMER_START, CANMID_DU_REGISTER, CANMID_DIAG,
    CANMID_VP_REGISTER, CANMID_VP_INIT, CANMID_MASK_INNER, CANMID_MASK,
    CANMID_IOC_SELF, CANMID_EXFM_USER, CANMID_IOC_RESOLVE,
    CANMID_IOC_CALL, CANMID_EXFM_SYNC, CANMID_EXFM_TOTAL,
    CANMID_END
};

enum canmid_outcome {
    CM_OK, CM_POSITIVE, CM_NEGATIVE, CM_NO_STATUS, CM_OTHER, CM_SYSTEM,
    CM_INVALID, CM_SELF_MISSING, CM_ROUTE_UNAVAILABLE, CM_ROUTE_KIND,
    CM_SEND_FAILED, CM_WAIT_FAILED, CM_REPLY_TIMEOUT, CM_REPLY_OTHER,
    CM_OUTCOME_END
};

/* Same common prefix and record size as the existing sign-only stream.
 * IOC entries carry a bounded ordinal and a classified status, never the
 * environment, object identifier, attributes or request/reply contents. */
struct canmid_timing {
    uint32_t ms;
    int32_t type;
    uint16_t attempt, outcome;
    int32_t elapsed_us;
};
_Static_assert(sizeof(struct canmid_timing) == sizeof(struct sc_event),
               "CANMID observer record size");

static inline void read_canmid_events(void) {
    static const char *const names[CANMID_END] = {
        "bindings", "canlib_enter", "canlib_init",
        "core_init", "failure_init", "pdm_init", "power_init",
        "exfm_enter", "exfm_init", "exfm_register", "exfm_get",
        "timer_init", "timer_start", "du_register", "diag_init",
        "vp_register", "vp_init", "mask_inner", "mask",
        "ioc_self", "exfm_user", "ioc_resolve", "ioc_call",
        "exfm_sync", "exfm_total"
    };
    static const char *const outcomes[CM_OUTCOME_END] = {
        "ok", "positive", "negative", "no_status", "other", "system",
        "invalid", "self_missing", "route_unavailable", "route_kind",
        "send_failed", "wait_failed", "reply_timeout", "reply_other"
    };
    static int fd = -1;
    static union {
        struct sc_event summary;
        struct canmid_timing timing;
    } item;
    static size_t have;
    unsigned i;
    if (fd < 0) fd = open(CANMID_EVENTS_FILE, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    for (i = 0; i < 64; ++i) {
        ssize_t n = read(fd, (char *)&item + have, sizeof(item) - have);
        if (n <= 0) break;
        have += (size_t)n;
        if (have != sizeof(item)) continue;
        have = 0;
        if (!item.summary.ms || item.summary.type < 0 || item.summary.type >= CANMID_END)
            continue;
        if (item.summary.type >= CANMID_IOC_SELF) {
            const struct canmid_timing *t = &item.timing;
            if (t->attempt && t->attempt <= CANMID_INIT_LIMIT &&
                t->outcome < CM_OUTCOME_END && t->elapsed_us >= -1)
                printf("GR86_TRACE_CANMID ms=%u event=%s attempt=%u status=%s elapsed_us=%d\n",
                       (unsigned)t->ms, names[t->type], (unsigned)t->attempt,
                       outcomes[t->outcome], (int)t->elapsed_us);
        } else if (item.summary.result >= -1 && item.summary.result <= 1 &&
                   (item.summary.error == 0 || item.summary.error == ENOSYS))
            printf("GR86_TRACE_CANMID ms=%u event=%s sign=%d error=%d\n",
                   (unsigned)item.summary.ms, names[item.summary.type],
                   (int)item.summary.result, (int)item.summary.error);
    }
}
#endif
