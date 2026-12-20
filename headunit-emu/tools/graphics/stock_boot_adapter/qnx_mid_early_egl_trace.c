/* Passive, MIDDraw-only QNX7 EGL entry trace for the emulator.
 * Logs before main and around the three calls that can make A14's initial
 * EGL setup return -1. Does not change arguments, results, or EGL error state.
 */
#include <EGL/egl.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char trace_path[] =
    "/dev/shmem/platform/gr86_mid_early_egl.log";

static void trace_line(const char *line)
{
    int fd = open(trace_path, O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd < 0) return;
    (void)write(fd, line, strlen(line));
    (void)close(fd);
}

__attribute__((constructor)) static void trace_loaded(void)
{
    const char *tag = getenv("GR86_TRACE_TAG");
    char line[128];
    (void)snprintf(line, sizeof(line),
        "GR86_EARLY_TRACE=loaded tag=%s pid=%ld\n",
        tag ? tag : "unset", (long)getpid());
    trace_line(line);
}

EGLDisplay eglGetDisplay(EGLNativeDisplayType native_display)
{
    static EGLDisplay (*next)(EGLNativeDisplayType);
    EGLDisplay result;
    int saved_errno;
    char line[128];
    if (!next) next = (EGLDisplay (*)(EGLNativeDisplayType))
        dlsym(RTLD_NEXT, "eglGetDisplay");
    if (!next) {
        trace_line("GR86_EGL_GET_DISPLAY=unresolved\n");
        return EGL_NO_DISPLAY;
    }
    result = next(native_display);
    saved_errno = errno;
    (void)snprintf(line, sizeof(line),
        "GR86_EGL_GET_DISPLAY native=%p result=%p errno=%d\n",
        (void *)(uintptr_t)native_display, (void *)result, saved_errno);
    trace_line(line);
    errno = saved_errno;
    return result;
}

EGLBoolean eglInitialize(EGLDisplay display, EGLint *major, EGLint *minor)
{
    static EGLBoolean (*next)(EGLDisplay, EGLint *, EGLint *);
    EGLBoolean result;
    int saved_errno;
    char line[128];
    if (!next) next = (EGLBoolean (*)(EGLDisplay, EGLint *, EGLint *))
        dlsym(RTLD_NEXT, "eglInitialize");
    if (!next) {
        trace_line("GR86_EGL_INITIALIZE=unresolved\n");
        return EGL_FALSE;
    }
    result = next(display, major, minor);
    saved_errno = errno;
    (void)snprintf(line, sizeof(line),
        "GR86_EGL_INITIALIZE display=%p result=%u major=%d minor=%d errno=%d\n",
        (void *)display, (unsigned)result,
        result && major ? *major : -1,
        result && minor ? *minor : -1,
        saved_errno);
    trace_line(line);
    errno = saved_errno;
    return result;
}
