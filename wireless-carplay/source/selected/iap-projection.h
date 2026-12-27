#ifndef GR86_IAP_PROJECTION_H
#define GR86_IAP_PROJECTION_H
#include "iap-route-watch.h"
#include <signal.h>

/* The caller owns this readiness marker for the usable route lifetime. */
int gr86_projection_ready(void);
bool gr86_projection_ready_drain(int marker);

/* Temporarily own dispatch on the same broker until this selection ends. */
bool gr86_projection_run(gr86_route *, int marker, const sigset_t *, const volatile sig_atomic_t *);
#endif
