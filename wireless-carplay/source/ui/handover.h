#ifndef GR86_UI_HANDOVER_H
#define GR86_UI_HANDOVER_H
#include <stdbool.h>
#include <stdint.h>

/* The UI worker owns START, END and ready(). The descriptor is process-owned.
 * Recheck current ownership on every event, including authenticated IPC EOF. */
int gr86_handover_fd(void);
bool gr86_handover_attached(void);
bool gr86_handover_ready(void);
bool gr86_handover_preempted(uint64_t generation);
bool gr86_handover_can_prompt(void); /* no active wireless or pending USB */
bool gr86_handover_clear(void);      /* non-draining observation */
bool gr86_handover_start(uint64_t generation);
void gr86_screen_step(uint64_t generation, int media);
void gr86_handover_end(uint64_t generation);
#endif
