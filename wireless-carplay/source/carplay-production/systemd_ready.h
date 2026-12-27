#ifndef GR86_SYSTEMD_READY_H
#define GR86_SYSTEMD_READY_H
#include <stdbool.h>
/* Return false if systemd requested notification and it could not be sent. */
bool gr86_systemd_ready(void);
#endif
