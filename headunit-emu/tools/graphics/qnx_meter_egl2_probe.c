/* Emulator-only diagnostic for unchanged A14 MIDDraw on QNX 7 VMware Screen.
 * The SDK board uses GLES2 and framebuffer pipeline 1; MIDDraw asks for ES3
 * and stock meter pipeline 2. Translate only the exact observed requests,
 * then log Screen and GL boundaries. This is not a production firmware shim.
 */
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <dlfcn.h>
#include <errno.h>
#include <screen/screen.h>
#include <sys/neutrino.h>
#include <sys/uio.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static screen_window_t observed_window;

/* VMware Gallium's window_surface_present sends command 0xce to svga_ch
 * after posting a Screen buffer. Observe only that command's completion.
 * The 12-byte envelope is read for filtering; no request/reply data is logged. */
long MsgSendvs(int coid, const struct iovec *siov, size_t sparts,
               void *rmsg, size_t rbytes)
{
    static long (*original)(int, const struct iovec *, size_t, void *, size_t);
    static unsigned observation_count;
    uint32_t envelope[3] = {0, 0, 0};
    int observe = 0;
    long result;
    int saved_errno;

    if (!original)
        original = (long (*)(int, const struct iovec *, size_t,
                             void *, size_t))dlsym(RTLD_NEXT, "MsgSendvs");
    if (!original) return -1;

    if (siov && sparts > 0 && siov[0].iov_base &&
        siov[0].iov_len >= sizeof(envelope)) {
        memcpy(envelope, siov[0].iov_base, sizeof(envelope));
        observe = envelope[0] == UINT32_C(0x7f9e2b4e) &&
                  envelope[1] == UINT32_C(0xce);
    }
    result = original(coid, siov, sparts, rmsg, rbytes);
    saved_errno = errno;
    if (observe && __sync_fetch_and_add(&observation_count, 1) < 16) {
        uint32_t sid = UINT32_MAX;
        char line[200];
        if (sparts > 1 && siov[1].iov_base &&
            siov[1].iov_len >= sizeof(sid))
            memcpy(&sid, siov[1].iov_base, sizeof(sid));
        int length = snprintf(line, sizeof(line),
            "GR86_VMWGFX_MSG cmd=0xce sid=%u result=%ld error=%d parts=%zu header_bytes=%zu payload_bytes=%zu reply_bytes=%zu\n",
            sid, result, result == -1 ? saved_errno : 0, sparts,
            siov[0].iov_len, sparts > 1 ? siov[1].iov_len : 0, rbytes);
        if (length > 0 && length < (int)sizeof(line))
            (void)write(STDERR_FILENO, line, (size_t)length);
    }
    errno = saved_errno;
    return result;
}

static void log_window_state(unsigned swap_index)
{
    static int (*get_iv)(screen_window_t, int, int *);
    static int (*get_cv)(screen_window_t, int, int, char *);
    static int (*get_pv)(screen_window_t, int, void **);
    static int (*get_display_iv)(screen_display_t, int, int *);
    int size[2] = {0, 0}, buffer[2] = {0, 0}, position[2] = {0, 0};
    int source[2] = {0, 0};
    int visible = -1, usage = -1, format = -1, count = -1;
    int zorder = -1, rotation = -1, pipeline = -1, display_id = -1;
    int rc_size, rc_buffer, rc_position, rc_visible, rc_usage;
    int rc_format, rc_count, rc_zorder, rc_rotation, rc_source;
    int rc_pipeline, rc_display = -1, rc_display_id = -1;
    int rc_class = -1;
    screen_display_t display = NULL;
    char window_class[64] = {0};
    char line[480];
    int length;
    if (!observed_window) return;
    if (!get_iv) {
        get_iv = (int (*)(screen_window_t, int, int *))
            dlsym(RTLD_NEXT, "screen_get_window_property_iv");
    }
    if (!get_pv) {
        get_pv = (int (*)(screen_window_t, int, void **))
            dlsym(RTLD_NEXT, "screen_get_window_property_pv");
    }
    if (!get_cv) {
        get_cv = (int (*)(screen_window_t, int, int, char *))
            dlsym(RTLD_NEXT, "screen_get_window_property_cv");
    }
    if (!get_display_iv) {
        get_display_iv = (int (*)(screen_display_t, int, int *))
            dlsym(RTLD_NEXT, "screen_get_display_property_iv");
    }
    if (!get_iv) return;
    rc_size = get_iv(observed_window, SCREEN_PROPERTY_SIZE, size);
    rc_buffer = get_iv(observed_window, SCREEN_PROPERTY_BUFFER_SIZE, buffer);
    rc_position = get_iv(observed_window, SCREEN_PROPERTY_POSITION, position);
    rc_source = get_iv(observed_window, SCREEN_PROPERTY_SOURCE_SIZE, source);
    rc_visible = get_iv(observed_window, SCREEN_PROPERTY_VISIBLE, &visible);
    rc_usage = get_iv(observed_window, SCREEN_PROPERTY_USAGE, &usage);
    rc_format = get_iv(observed_window, SCREEN_PROPERTY_FORMAT, &format);
    rc_count = get_iv(observed_window, SCREEN_PROPERTY_BUFFER_COUNT, &count);
    rc_zorder = get_iv(observed_window, SCREEN_PROPERTY_ZORDER, &zorder);
    rc_rotation = get_iv(observed_window, SCREEN_PROPERTY_ROTATION, &rotation);
    rc_pipeline = get_iv(observed_window, SCREEN_PROPERTY_PIPELINE, &pipeline);
    if (get_cv)
        rc_class = get_cv(observed_window, SCREEN_PROPERTY_CLASS,
                          (int)sizeof(window_class) - 1, window_class);
    if (get_pv) {
        rc_display = get_pv(observed_window, SCREEN_PROPERTY_DISPLAY,
                            (void **)&display);
    }
    if (rc_display == 0 && display && get_display_iv) {
        rc_display_id = get_display_iv(display, SCREEN_PROPERTY_ID,
                                       &display_id);
    }
    length = snprintf(line, sizeof(line),
                      "GR86_SCREEN_WINDOW swap=%u size=%d,%d/%d buffer=%d,%d/%d pos=%d,%d/%d source=%d,%d/%d visible=%d/%d usage=0x%x/%d format=%d/%d count=%d/%d z=%d/%d rotation=%d/%d pipeline=%d/%d display=%d/%d/%d\n",
                      swap_index, size[0], size[1], rc_size,
                      buffer[0], buffer[1], rc_buffer,
                      position[0], position[1], rc_position,
                      source[0], source[1], rc_source,
                      visible, rc_visible, usage, rc_usage,
                      format, rc_format, count, rc_count,
                      zorder, rc_zorder, rotation, rc_rotation,
                      pipeline, rc_pipeline,
                      display_id, rc_display, rc_display_id);
    if (length > 0 && length < (int)sizeof(line))
        (void)write(STDERR_FILENO, line, (size_t)length);
    length = snprintf(line, sizeof(line),
                      "GR86_SCREEN_CLASS swap=%u class=%s result=%d\n",
                      swap_index, window_class, rc_class);
    if (length > 0 && length < (int)sizeof(line))
        (void)write(STDERR_FILENO, line, (size_t)length);
}

#ifdef GR86_TRACE_WINDOW_BUFFER_PROPERTIES
int screen_create_window_buffers(screen_window_t window, int count)
{
    static int (*original)(screen_window_t, int);
    static int (*get_iv)(screen_window_t, int, int *);
    static unsigned observations;
    const int props[] = { SCREEN_PROPERTY_SIZE, SCREEN_PROPERTY_BUFFER_SIZE,
        SCREEN_PROPERTY_USAGE, SCREEN_PROPERTY_PIPELINE,
        SCREEN_PROPERTY_ROTATION, SCREEN_PROPERTY_FORMAT,
        SCREEN_PROPERTY_BUFFER_COUNT };
    int before[7][4], after[7][4], before_rc[7], after_rc[7];
    int result, saved_errno, incoming_errno = errno;
    unsigned i, index;
    char line[200];
    int length;
    if (!original)
        original = (int (*)(screen_window_t, int))
            dlsym(RTLD_NEXT, "screen_create_window_buffers");
    if (!original) { errno = ENOSYS; return -1; }
    index = __sync_fetch_and_add(&observations, 1);
    if (index < 8 && !get_iv)
        get_iv = (int (*)(screen_window_t, int, int *))
            dlsym(RTLD_NEXT, "screen_get_window_property_iv");
    for (i = 0; i < 7; ++i) {
        unsigned j;
        for (j = 0; j < 4; ++j)
            before[i][j] = after[i][j] = -1;
        before_rc[i] = after_rc[i] = -1;
        if (index < 8 && get_iv)
            before_rc[i] = get_iv(window, props[i], before[i]);
    }
    errno = incoming_errno;
    result = original(window, count);
    saved_errno = errno;
    if (index < 8) {
        for (i = 0; i < 7; ++i)
            if (get_iv)
                after_rc[i] = get_iv(window, props[i], after[i]);
        length = snprintf(line, sizeof(line),
            "GR86_SCREEN_CREATE_BUFFERS index=%u count=%d result=%d errno=%d\n",
            index, count, result, result ? saved_errno : 0);
        if (length > 0 && length < (int)sizeof(line))
            (void)write(STDERR_FILENO, line, (size_t)length);
        for (i = 0; i < 7; ++i) {
            length = snprintf(line, sizeof(line),
                "GR86_SCREEN_BUFFER_PROP index=%u property=%d before_rc=%d before=%d,%d after_rc=%d after=%d,%d\n",
                index, props[i], before_rc[i], before[i][0], before[i][1],
                after_rc[i], after[i][0], after[i][1]);
            if (length > 0 && length < (int)sizeof(line))
                (void)write(STDERR_FILENO, line, (size_t)length);
        }
    }
    errno = saved_errno;
    return result;
}

#endif

int screen_set_window_property_iv(screen_window_t window, int property,
                                  const int *values)
{
    static int (*original)(screen_window_t, int, const int *);
    int result;
    if (!original) {
        original = (int (*)(screen_window_t, int, const int *))
            dlsym(RTLD_NEXT, "screen_set_window_property_iv");
    }
    if (!original) return -1;
    if (values &&
        ((property == SCREEN_PROPERTY_PIPELINE && values[0] == 2) ||
         (property == SCREEN_PROPERTY_USAGE &&
          values[0] == (SCREEN_USAGE_OPENGL_ES3 | SCREEN_USAGE_OVERLAY)))) {
        const int translated = property == SCREEN_PROPERTY_PIPELINE ?
            1 : SCREEN_USAGE_OPENGL_ES2;
        result = original(window, property, &translated);
        {
            char log_line[128];
            int length = snprintf(log_line, sizeof(log_line),
                                  "GR86_SCREEN_METER_TO_VMWARE property=%d original=0x%x translated=0x%x result=%d\n",
                                  property, (unsigned)values[0],
                                  (unsigned)translated, result);
            if (length > 0 && length < (int)sizeof(log_line))
                (void)write(STDERR_FILENO, log_line, (size_t)length);
        }
    } else {
        result = original(window, property, values);
    }
    if ((property == SCREEN_PROPERTY_USAGE ||
         property == SCREEN_PROPERTY_PIPELINE) && values) {
        char log_line[112];
        int length = snprintf(log_line, sizeof(log_line),
                              "GR86_SCREEN_IV_SET property=%d value=0x%x result=%d\n",
                              property, (unsigned)values[0], result);
        if (length > 0 && length < (int)sizeof(log_line))
            (void)write(STDERR_FILENO, log_line, (size_t)length);
    }
    return result;
}

int screen_post_window(screen_window_t window, screen_buffer_t buffer,
                       int count, const int *dirty_rects, int flags)
{
    static int (*original)(screen_window_t, screen_buffer_t, int,
                           const int *, int);
    static int (*get_window_iv)(screen_window_t, int, int *);
    static int (*get_window_pv)(screen_window_t, int, void **);
    static unsigned post_count;
    int result, saved_errno;
    unsigned index;
    if (!original) {
        original = (int (*)(screen_window_t, screen_buffer_t, int,
                            const int *, int))dlsym(RTLD_NEXT,
                                                    "screen_post_window");
    }
    if (!original) return -1;
    result = original(window, buffer, count, dirty_rects, flags);
    saved_errno = errno;
    index = __sync_fetch_and_add(&post_count, 1);
    if (index < 8) {
        char line[320];
        int length = snprintf(line, sizeof(line),
                              "GR86_SCREEN_POST index=%u window=%p buffer=%p result=%d error=%d count=%d flags=%d\n",
                              index, (void *)window, (void *)buffer,
                              result, result != 0 ? saved_errno : 0,
                              count, flags);
        if (length > 0 && length < (int)sizeof(line))
            (void)write(STDERR_FILENO, line, (size_t)length);

        if (!get_window_iv)
            get_window_iv = (int (*)(screen_window_t, int, int *))
                dlsym(RTLD_NEXT, "screen_get_window_property_iv");
        if (!get_window_pv)
            get_window_pv = (int (*)(screen_window_t, int, void **))
                dlsym(RTLD_NEXT, "screen_get_window_property_pv");
        if (result == 0 && get_window_iv && get_window_pv) {
            void *front = NULL;
            void *render[4] = {NULL, NULL, NULL, NULL};
            int render_count = -1;
            int rc_front, rc_count, rc_render = -1;

            rc_front = get_window_pv(window, SCREEN_PROPERTY_FRONT_BUFFER,
                                     &front);
            rc_count = get_window_iv(window,
                                     SCREEN_PROPERTY_RENDER_BUFFER_COUNT,
                                     &render_count);
            if (rc_count == 0 && render_count > 0 && render_count <= 4)
                rc_render = get_window_pv(window,
                              SCREEN_PROPERTY_RENDER_BUFFERS, render);
            length = snprintf(line, sizeof(line),
                "GR86_SCREEN_POST_BUFFERS index=%u posted=%p front=%p/%d render_count=%d/%d render=%p,%p,%p,%p/%d\n",
                index, (void *)buffer, front, rc_front, render_count,
                rc_count, render[0], render[1], render[2], render[3],
                rc_render);
            if (length > 0 && length < (int)sizeof(line))
                (void)write(STDERR_FILENO, line, (size_t)length);
        }
    }
    errno = saved_errno;
    return result;
}

/* VMware Gallium reads these two properties inside window_surface_present.
 * Observe the vendor's actual queries without adding another Screen call. */
int screen_get_buffer_property_iv(screen_buffer_t buffer, int property,
                                  int *value)
{
    static int (*original)(screen_buffer_t, int, int *);
    static unsigned observation_count;
    int result, saved_errno;

    if (!original)
        original = (int (*)(screen_buffer_t, int, int *))
            dlsym(RTLD_NEXT, "screen_get_buffer_property_iv");
    if (!original) return -1;
    result = original(buffer, property, value);
    saved_errno = errno;
    if (property == SCREEN_PROPERTY_PHYSICALLY_CONTIGUOUS &&
        __sync_fetch_and_add(&observation_count, 1) < 16) {
        char line[192];
        int length = snprintf(line, sizeof(line),
            "GR86_EGL_BUFFER_CONTIGUOUS buffer=%p result=%d error=%d value=%d\n",
            (void *)buffer, result, result != 0 ? saved_errno : 0,
            result == 0 && value ? *value : -1);
        if (length > 0 && length < (int)sizeof(line))
            (void)write(STDERR_FILENO, line, (size_t)length);
    }
    errno = saved_errno;
    return result;
}

int screen_get_buffer_property_llv(screen_buffer_t buffer, int property,
                                   long long *value)
{
    static int (*original)(screen_buffer_t, int, long long *);
    static unsigned observation_count;
    int result, saved_errno;

    if (!original)
        original = (int (*)(screen_buffer_t, int, long long *))
            dlsym(RTLD_NEXT, "screen_get_buffer_property_llv");
    if (!original) return -1;
    result = original(buffer, property, value);
    saved_errno = errno;
    if (property == SCREEN_PROPERTY_PHYSICAL_ADDRESS &&
        __sync_fetch_and_add(&observation_count, 1) < 16) {
        char line[192];
        int length = snprintf(line, sizeof(line),
            "GR86_EGL_BUFFER_PHYSICAL buffer=%p result=%d error=%d nonzero=%d\n",
            (void *)buffer, result, result != 0 ? saved_errno : 0,
            result == 0 && value && *value != 0);
        if (length > 0 && length < (int)sizeof(line))
            (void)write(STDERR_FILENO, line, (size_t)length);
    }
    errno = saved_errno;
    return result;
}

int screen_get_buffer_property_pv(screen_buffer_t buffer, int property,
                                  void **value)
{
    static int (*original)(screen_buffer_t, int, void **);
    static unsigned observation_count;
    int result, saved_errno;

    if (!original)
        original = (int (*)(screen_buffer_t, int, void **))
            dlsym(RTLD_NEXT, "screen_get_buffer_property_pv");
    if (!original) return -1;
    result = original(buffer, property, value);
    saved_errno = errno;
    if (property == SCREEN_PROPERTY_EGL_HANDLE &&
        __sync_fetch_and_add(&observation_count, 1) < 24) {
        uint32_t sid = result == 0 && value ?
            (uint32_t)(uintptr_t)*value : UINT32_MAX;
        char line[160];
        int length = snprintf(line, sizeof(line),
            "GR86_EGL_BUFFER_SID buffer=%p sid=%u result=%d error=%d\n",
            (void *)buffer, sid, result, result != 0 ? saved_errno : 0);
        if (length > 0 && length < (int)sizeof(line))
            (void)write(STDERR_FILENO, line, (size_t)length);
    }
    errno = saved_errno;
    return result;
}

EGLBoolean eglChooseConfig(EGLDisplay display, const EGLint *attributes,
                           EGLConfig *configs, EGLint config_size,
                           EGLint *num_configs)
{
    static EGLBoolean (*original)(EGLDisplay, const EGLint *, EGLConfig *,
                                  EGLint, EGLint *);
    static const EGLint exact_mid_attrs[] = {
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8,
        EGL_ALPHA_SIZE, 8, EGL_DEPTH_SIZE, 24,
        EGL_RENDERABLE_TYPE, 0x40, EGL_NONE
    };
    char log_line[256];
    EGLint translated[sizeof(exact_mid_attrs) / sizeof(exact_mid_attrs[0])];
    EGLBoolean result;
    int exact = attributes != 0;
    unsigned i;

    if (!original) {
        original = (EGLBoolean (*)(EGLDisplay, const EGLint *, EGLConfig *,
                                   EGLint, EGLint *))dlsym(RTLD_NEXT,
                                                          "eglChooseConfig");
    }
    if (!original) return EGL_FALSE;
    for (i = 0; exact && i < sizeof(exact_mid_attrs) / sizeof(exact_mid_attrs[0]); ++i) {
        if (attributes[i] != exact_mid_attrs[i]) exact = 0;
    }
    if (attributes && attributes[0] == EGL_RED_SIZE) {
        int length = snprintf(log_line, sizeof(log_line),
                              "GR86_EGL_CHOOSE_INPUTS %x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x,%x exact=%d\n",
                              attributes[0], attributes[1], attributes[2],
                              attributes[3], attributes[4], attributes[5],
                              attributes[6], attributes[7], attributes[8],
                              attributes[9], attributes[10], attributes[11],
                              attributes[12], exact);
        if (length > 0 && length < (int)sizeof(log_line))
            (void)write(STDERR_FILENO, log_line, (size_t)length);
    }
    if (exact) {
        for (i = 0; i < sizeof(translated) / sizeof(translated[0]); ++i)
            translated[i] = exact_mid_attrs[i];
        translated[11] = EGL_OPENGL_ES2_BIT;
        attributes = translated;
    }
    result = original(display, attributes, configs, config_size, num_configs);
    if (exact) {
        int count = num_configs ? *num_configs : -1;
        int selected = configs && config_size > 0 && count > 0 && configs[0];
        int length = snprintf(log_line, sizeof(log_line),
                              "GR86_EGL_CHOOSE_ES2 result=%d count=%d config=%d\n",
                              (int)result, count, selected);
        if (length > 0 && length < (int)sizeof(log_line))
            (void)write(STDERR_FILENO, log_line, (size_t)length);
    }
    return result;
}

EGLContext eglCreateContext(EGLDisplay display, EGLConfig config,
                            EGLContext share, const EGLint *attributes)
{
    static EGLContext (*original)(EGLDisplay, EGLConfig, EGLContext,
                                  const EGLint *);
    static const char marker[] = "GR86_EGL3_TO_2_EXACT_DIAGNOSTIC\n";
    static const char success[] = "GR86_EGL2_CONTEXT_CREATED\n";
    static const char failure[] = "GR86_EGL2_CONTEXT_FAILED\n";
    if (!original) {
        original = (EGLContext (*)(EGLDisplay, EGLConfig, EGLContext,
                                   const EGLint *))dlsym(RTLD_NEXT,
                                                         "eglCreateContext");
    }
    if (!original) return EGL_NO_CONTEXT;

    /* MIDDraw's decoded list is exactly {0x3098,3,0x3038}; do not touch
       another app, attribute ordering, or other requested version. */
    if (attributes && attributes[0] == EGL_CONTEXT_CLIENT_VERSION &&
        attributes[1] == 3 && attributes[2] == EGL_NONE) {
        const EGLint exact_es2[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
        EGLContext context;
        (void)write(STDERR_FILENO, marker, sizeof(marker) - 1);
        context = original(display, config, share, exact_es2);
        if (context != EGL_NO_CONTEXT) {
            (void)write(STDERR_FILENO, success, sizeof(success) - 1);
        } else {
            (void)write(STDERR_FILENO, failure, sizeof(failure) - 1);
        }
        return context;
    }
    return original(display, config, share, attributes);
}

EGLSurface eglCreateWindowSurface(EGLDisplay display, EGLConfig config,
                                  EGLNativeWindowType window,
                                  const EGLint *attributes)
{
    static EGLSurface (*original)(EGLDisplay, EGLConfig, EGLNativeWindowType,
                                  const EGLint *);
    static const char success[] = "GR86_EGL_WINDOW_SURFACE_CREATED\n";
    static const char failure[] = "GR86_EGL_WINDOW_SURFACE_FAILED\n";
    char inputs[96];
    EGLSurface surface;
    if (!original) {
        original = (EGLSurface (*)(EGLDisplay, EGLConfig,
                                   EGLNativeWindowType, const EGLint *))
            dlsym(RTLD_NEXT, "eglCreateWindowSurface");
    }
    {
        int length = snprintf(inputs, sizeof(inputs),
                              "GR86_EGL_WINDOW_INPUTS config=%d window=%d\n",
                              config != 0, window != 0);
        if (length > 0 && length < (int)sizeof(inputs))
            (void)write(STDERR_FILENO, inputs, (size_t)length);
    }
    surface = original ? original(display, config, window, attributes)
                       : EGL_NO_SURFACE;
    if (surface != EGL_NO_SURFACE) {
        observed_window = (screen_window_t)window;
        (void)write(STDERR_FILENO, success, sizeof(success) - 1);
    } else {
        (void)write(STDERR_FILENO, failure, sizeof(failure) - 1);
    }
    return surface;
}

EGLBoolean eglMakeCurrent(EGLDisplay display, EGLSurface draw,
                          EGLSurface read, EGLContext context)
{
    static EGLBoolean (*original)(EGLDisplay, EGLSurface, EGLSurface,
                                  EGLContext);
    static const char success[] = "GR86_EGL_MAKE_CURRENT_OK\n";
    static const char failure[] = "GR86_EGL_MAKE_CURRENT_FAILED\n";
    EGLBoolean result;
    if (!original) {
        original = (EGLBoolean (*)(EGLDisplay, EGLSurface, EGLSurface,
                                   EGLContext))dlsym(RTLD_NEXT,
                                                     "eglMakeCurrent");
    }
    result = original ? original(display, draw, read, context) : EGL_FALSE;
    if (result) {
        (void)write(STDERR_FILENO, success, sizeof(success) - 1);
    } else {
        (void)write(STDERR_FILENO, failure, sizeof(failure) - 1);
    }
    return result;
}

EGLBoolean eglSwapInterval(EGLDisplay display, EGLint interval)
{
    static EGLBoolean (*original)(EGLDisplay, EGLint);
    static const char success[] = "GR86_EGL_SWAP_INTERVAL_OK\n";
    static const char failure[] = "GR86_EGL_SWAP_INTERVAL_FAILED\n";
    EGLBoolean result;
    if (!original) {
        original = (EGLBoolean (*)(EGLDisplay, EGLint))
            dlsym(RTLD_NEXT, "eglSwapInterval");
    }
    result = original ? original(display, interval) : EGL_FALSE;
    if (result) {
        (void)write(STDERR_FILENO, success, sizeof(success) - 1);
    } else {
        (void)write(STDERR_FILENO, failure, sizeof(failure) - 1);
    }
    return result;
}

/* Read-only diagnostic of Screen's visible MIDDraw window after a real swap.
 * The pixmap is private to MIDDraw's existing Screen context and is never
 * posted. This distinguishes GL backbuffer pixels from Screen window pixels.
 */
static void capture_screen_window(unsigned swap_index)
{
    static int (*get_window_iv)(screen_window_t, int, int *);
    static int (*get_window_pv)(screen_window_t, int, void **);
    static int (*create_pixmap)(screen_pixmap_t *, screen_context_t);
    static int (*set_pixmap_iv)(screen_pixmap_t, int, const int *);
    static int (*create_buffer)(screen_pixmap_t);
    static int (*get_pixmap_pv)(screen_pixmap_t, int, void **);
    static int (*get_buffer_pv)(screen_buffer_t, int, void **);
    static int (*get_buffer_iv)(screen_buffer_t, int, int *);
    static int (*read_window)(screen_window_t, screen_buffer_t, int,
                              const int *, int);
    static int (*flush_context)(screen_context_t, int);
    static int (*destroy_pixmap)(screen_pixmap_t);
    screen_context_t context = NULL;
    screen_pixmap_t pixmap = NULL;
    screen_buffer_t buffer = NULL;
    void *pointer = NULL;
    int size[2] = {0, 0};
    const int format = SCREEN_FORMAT_RGBA8888;
    const int usage = SCREEN_USAGE_NATIVE | SCREEN_USAGE_READ |
                      SCREEN_USAGE_WRITE;
    int stride = 0, stage = 0, failure_errno = 0;
    size_t nonzero = 0;
    uint64_t fnv = UINT64_C(14695981039346656037);
    char line[176];
    int length;
    int x, y;
    FILE *image = NULL;
    const char *path = swap_index == 4 ?
        "/dev/shmem/capture/screen-window.ppm" :
        "/dev/shmem/capture/screen-window-after8.ppm";

    if (!observed_window) return;
    if (!get_window_iv)
        get_window_iv = (int (*)(screen_window_t, int, int *))
            dlsym(RTLD_NEXT, "screen_get_window_property_iv");
    if (!get_window_pv)
        get_window_pv = (int (*)(screen_window_t, int, void **))
            dlsym(RTLD_NEXT, "screen_get_window_property_pv");
    if (!create_pixmap)
        create_pixmap = (int (*)(screen_pixmap_t *, screen_context_t))
            dlsym(RTLD_NEXT, "screen_create_pixmap");
    if (!set_pixmap_iv)
        set_pixmap_iv = (int (*)(screen_pixmap_t, int, const int *))
            dlsym(RTLD_NEXT, "screen_set_pixmap_property_iv");
    if (!create_buffer)
        create_buffer = (int (*)(screen_pixmap_t))
            dlsym(RTLD_NEXT, "screen_create_pixmap_buffer");
    if (!get_pixmap_pv)
        get_pixmap_pv = (int (*)(screen_pixmap_t, int, void **))
            dlsym(RTLD_NEXT, "screen_get_pixmap_property_pv");
    if (!get_buffer_pv)
        get_buffer_pv = (int (*)(screen_buffer_t, int, void **))
            dlsym(RTLD_NEXT, "screen_get_buffer_property_pv");
    if (!get_buffer_iv)
        get_buffer_iv = (int (*)(screen_buffer_t, int, int *))
            dlsym(RTLD_NEXT, "screen_get_buffer_property_iv");
    if (!read_window)
        read_window = (int (*)(screen_window_t, screen_buffer_t, int,
                               const int *, int))
            dlsym(RTLD_NEXT, "screen_read_window");
    if (!flush_context)
        flush_context = (int (*)(screen_context_t, int))
            dlsym(RTLD_NEXT, "screen_flush_context");
    if (!destroy_pixmap)
        destroy_pixmap = (int (*)(screen_pixmap_t))
            dlsym(RTLD_NEXT, "screen_destroy_pixmap");
    if (!get_window_iv || !get_window_pv || !create_pixmap || !set_pixmap_iv ||
        !create_buffer || !get_pixmap_pv || !get_buffer_pv ||
        !get_buffer_iv || !read_window || !flush_context ||
        !destroy_pixmap) {
        stage = 1;
        goto done;
    }
    if (get_window_pv(observed_window, SCREEN_PROPERTY_CONTEXT,
                      (void **)&context) != 0 || !context) {
        stage = 2; failure_errno = errno; goto done;
    }
    if (get_window_iv(observed_window, SCREEN_PROPERTY_BUFFER_SIZE, size) != 0 ||
        size[0] < 1 || size[1] < 1 || size[0] > 1024 || size[1] > 1024) {
        stage = 3; failure_errno = errno; goto done;
    }
    if (create_pixmap(&pixmap, context) != 0 || !pixmap) {
        stage = 4; failure_errno = errno; goto done;
    }
    if (set_pixmap_iv(pixmap, SCREEN_PROPERTY_BUFFER_SIZE, size) != 0 ||
        set_pixmap_iv(pixmap, SCREEN_PROPERTY_FORMAT, &format) != 0 ||
        set_pixmap_iv(pixmap, SCREEN_PROPERTY_USAGE, &usage) != 0) {
        stage = 5; failure_errno = errno; goto done;
    }
    if (create_buffer(pixmap) != 0) {
        stage = 6; failure_errno = errno; goto done;
    }
    if (get_pixmap_pv(pixmap, SCREEN_PROPERTY_RENDER_BUFFERS,
                      (void **)&buffer) != 0 || !buffer) {
        stage = 7; failure_errno = errno; goto done;
    }
    if (flush_context(context, SCREEN_WAIT_IDLE) != 0) {
        stage = 14; failure_errno = errno; goto done;
    }
    if (read_window(observed_window, buffer, 0, NULL, 0) != 0) {
        stage = 8; failure_errno = errno; goto done;
    }
    if (get_buffer_pv(buffer, SCREEN_PROPERTY_POINTER, &pointer) != 0 ||
        !pointer || get_buffer_iv(buffer, SCREEN_PROPERTY_STRIDE, &stride) != 0 ||
        stride < size[0] * 4 || stride > 8192) {
        stage = 9; failure_errno = errno; goto done;
    }
    image = fopen(path, "wb");
    if (!image) {
        stage = 10; failure_errno = errno; goto done;
    }
    if (fprintf(image, "P6\n%d %d\n255\n", size[0], size[1]) < 0) {
        stage = 11; failure_errno = errno; goto done;
    }
    for (y = 0; y < size[1]; ++y) {
        const unsigned char *row = (const unsigned char *)pointer +
                                   (size_t)y * (size_t)stride;
        for (x = 0; x < size[0]; ++x) {
            unsigned char rgb[3] = {row[x * 4], row[x * 4 + 1],
                                    row[x * 4 + 2]};
            int channel;
            for (channel = 0; channel < 3; ++channel) {
                nonzero += rgb[channel] != 0;
                fnv ^= rgb[channel];
                fnv *= UINT64_C(1099511628211);
            }
            if (fwrite(rgb, 1, sizeof(rgb), image) != sizeof(rgb)) {
                stage = 12; failure_errno = errno; goto done;
            }
        }
    }
done:
    if (image && fclose(image) != 0 && stage == 0) {
        stage = 13;
        failure_errno = errno;
    }
    if (pixmap) (void)destroy_pixmap(pixmap);
    length = snprintf(line, sizeof(line),
                      "GR86_SCREEN_READ_WINDOW swap=%u stage=%d errno=%d width=%d height=%d stride=%d nonzero_rgb=%lu fnv=%016llx\n",
                      swap_index, stage, failure_errno, size[0], size[1], stride,
                      (unsigned long)nonzero, (unsigned long long)fnv);
    if (length > 0 && length < (int)sizeof(line))
        (void)write(STDERR_FILENO, line, (size_t)length);
}

EGLBoolean eglSwapBuffers(EGLDisplay display, EGLSurface surface)
{
    static EGLBoolean (*original)(EGLDisplay, EGLSurface);
    static void (*read_pixels)(GLint, GLint, GLsizei, GLsizei, GLenum, GLenum,
                               void *);
    static void (*get_integer)(GLenum, GLint *);
    static const GLubyte *(*get_string)(GLenum);
    static void (*bind_framebuffer)(GLenum, GLuint);
    static GLenum (*get_gl_error)(void);
    static EGLSurface (*get_current_surface)(EGLint);
    static GLboolean (*is_enabled)(GLenum);
    static unsigned swaps;
    EGLBoolean result;
    if (!original) {
        original = (EGLBoolean (*)(EGLDisplay, EGLSurface))
            dlsym(RTLD_NEXT, "eglSwapBuffers");
    }
    if (!read_pixels) {
        read_pixels = (void (*)(GLint, GLint, GLsizei, GLsizei, GLenum,
                                GLenum, void *))dlsym(RTLD_NEXT,
                                                      "glReadPixels");
    }
    if (!get_integer) {
        get_integer = (void (*)(GLenum, GLint *))
            dlsym(RTLD_NEXT, "glGetIntegerv");
    }
    if (!get_string) {
        get_string = (const GLubyte *(*)(GLenum))
            dlsym(RTLD_NEXT, "glGetString");
    }
    if (!bind_framebuffer) {
        bind_framebuffer = (void (*)(GLenum, GLuint))
            dlsym(RTLD_NEXT, "glBindFramebuffer");
    }
    if (!get_gl_error)
        get_gl_error = (GLenum (*)(void))dlsym(RTLD_NEXT, "glGetError");
    if (!get_current_surface)
        get_current_surface = (EGLSurface (*)(EGLint))
            dlsym(RTLD_NEXT, "eglGetCurrentSurface");
    if (!is_enabled)
        is_enabled = (GLboolean (*)(GLenum))
            dlsym(RTLD_NEXT, "glIsEnabled");
    if (swaps == 0 || swaps == 4) {
        GLint viewport[4] = {0, 0, 480, 272};
        int width, height, x0, y0;
        size_t bytes;
        if (swaps == 4 && get_string) {
            const GLubyte *renderer = get_string(GL_RENDERER);
            const GLubyte *version = get_string(GL_VERSION);
            char renderer_line[256];
            int renderer_length = snprintf(renderer_line,
                sizeof(renderer_line),
                "GR86_GL_ID renderer=%.*s version=%.*s\n",
                96, renderer ? (const char *)renderer : "(null)",
                96, version ? (const char *)version : "(null)");
            if (renderer_length > 0 &&
                renderer_length < (int)sizeof(renderer_line))
                (void)write(STDERR_FILENO, renderer_line,
                            (size_t)renderer_length);
        }
        if (get_integer) get_integer(GL_VIEWPORT, viewport);
        x0 = viewport[0]; y0 = viewport[1];
        width = viewport[2]; height = viewport[3];
        if (x0 < 0 || y0 < 0 || width < 1 || height < 1 ||
            width > 1024 || height > 1024 || width * height > 1048576) {
            x0 = 0; y0 = 0; width = 480; height = 272;
        }
        bytes = (size_t)width * height * 4;
        {
            char line[128];
            int length = snprintf(line, sizeof(line),
                                  "GR86_GL_VIEWPORT swap=%u x=%d y=%d width=%d height=%d\n",
                                  swaps, x0, y0, width, height);
            if (length > 0 && length < (int)sizeof(line))
                (void)write(STDERR_FILENO, line, (size_t)length);
        }
        unsigned char *pixels = read_pixels ? calloc(1, bytes) : 0;
        if (pixels) {
            int state_probe = swaps == 4 && getenv("GR86_GL_STATE_PROBE") &&
                strcmp(getenv("GR86_GL_STATE_PROBE"), "1") == 0;
            GLenum error_before = GL_NO_ERROR;
            GLenum error_after = GL_NO_ERROR;
            size_t nonzero = 0;
            uint64_t fnv = UINT64_C(14695981039346656037);
            size_t i;
            char line[128];
            if (state_probe && get_integer) {
                GLint fb = -1, pack = -1, program = -1;
                GLint active_texture = -1, texture_2d = -1;
                GLint scissor_box[4] = {-1, -1, -1, -1};
                GLboolean scissor = GL_FALSE;
                EGLSurface draw = get_current_surface ?
                    get_current_surface(EGL_DRAW) : EGL_NO_SURFACE;
                EGLSurface read = get_current_surface ?
                    get_current_surface(EGL_READ) : EGL_NO_SURFACE;
                const GLubyte *extensions = get_string ?
                    get_string(GL_EXTENSIONS) : NULL;
                int framebuffer_blit = extensions &&
                    strstr((const char *)extensions, "GL_EXT_framebuffer_blit");
                GLint read_fb = -1;
                char state_line[360];
                int state_length;
                get_integer(GL_FRAMEBUFFER_BINDING, &fb);
                get_integer(GL_PACK_ALIGNMENT, &pack);
                get_integer(GL_CURRENT_PROGRAM, &program);
                get_integer(GL_ACTIVE_TEXTURE, &active_texture);
                get_integer(GL_TEXTURE_BINDING_2D, &texture_2d);
                get_integer(GL_SCISSOR_BOX, scissor_box);
                if (is_enabled) scissor = is_enabled(GL_SCISSOR_TEST);
                /* ES2 has only one framebuffer binding. The distinct read
                 * binding is queried only if the ES2 blit extension exists. */
                if (framebuffer_blit)
                    get_integer(0x8caa, &read_fb);
                state_length = snprintf(state_line, sizeof(state_line),
                    "GR86_GL_READ_STATE swap=%u egl_arg=%p egl_draw=%p egl_read=%p fb=%d read_fb=%d ext_blit=%d pack=%d program=%d active_texture=%d tex2d=%d scissor=%d box=%d,%d,%d,%d\n",
                    swaps, (void *)surface, (void *)draw, (void *)read,
                    fb, read_fb, framebuffer_blit, pack, program,
                    active_texture, texture_2d, (int)scissor,
                    scissor_box[0], scissor_box[1],
                    scissor_box[2], scissor_box[3]);
                if (state_length > 0 && state_length < (int)sizeof(state_line))
                    (void)write(STDERR_FILENO, state_line,
                                (size_t)state_length);
                /* Diagnostic only: glGetError consumes the error flag. */
                if (get_gl_error) error_before = get_gl_error();
            }
            read_pixels(x0, y0, width, height, GL_RGBA, GL_UNSIGNED_BYTE,
                        pixels);
            if (state_probe && get_gl_error) {
                char error_line[128];
                int error_length;
                error_after = get_gl_error();
                error_length = snprintf(error_line, sizeof(error_line),
                    "GR86_GL_READ_ERROR swap=%u before=0x%x after=0x%x\n",
                    swaps, (unsigned)error_before, (unsigned)error_after);
                if (error_length > 0 && error_length < (int)sizeof(error_line))
                    (void)write(STDERR_FILENO, error_line,
                                (size_t)error_length);
            }
            if (swaps == 4 && get_integer) {
                GLint framebuffer = -1;
                char state_line[160];
                int state_length;
                get_integer(GL_FRAMEBUFFER_BINDING, &framebuffer);
                state_length = snprintf(state_line, sizeof(state_line),
                                        "GR86_GL_FRAMEBUFFER_BINDING swap=%u value=%d\n",
                                        swaps, framebuffer);
                if (state_length > 0 && state_length < (int)sizeof(state_line))
                    (void)write(STDERR_FILENO, state_line,
                                (size_t)state_length);
                if (framebuffer > 0 && bind_framebuffer) {
                    unsigned char *default_pixels = calloc(1, bytes);
                    if (default_pixels) {
                        size_t default_nonzero = 0;
                        uint64_t default_fnv = UINT64_C(14695981039346656037);
                        bind_framebuffer(GL_FRAMEBUFFER, 0);
                        read_pixels(x0, y0, width, height, GL_RGBA,
                                    GL_UNSIGNED_BYTE, default_pixels);
                        for (i = 0; i < bytes; ++i) {
                            if ((i & 3) != 3 && default_pixels[i])
                                ++default_nonzero;
                            default_fnv ^= default_pixels[i];
                            default_fnv *= UINT64_C(1099511628211);
                        }
                        bind_framebuffer(GL_FRAMEBUFFER, (GLuint)framebuffer);
                        state_length = snprintf(state_line, sizeof(state_line),
                                                "GR86_GL_DEFAULT_BUFFER swap=%u nonzero_rgb=%lu fnv=%016llx\n",
                                                swaps, (unsigned long)default_nonzero,
                                                (unsigned long long)default_fnv);
                        if (state_length > 0 &&
                            state_length < (int)sizeof(state_line))
                            (void)write(STDERR_FILENO, state_line,
                                        (size_t)state_length);
                        free(default_pixels);
                    }
                }
            }
            for (i = 0; i < bytes; ++i) {
                if ((i & 3) != 3 && pixels[i]) ++nonzero;
                fnv ^= pixels[i];
                fnv *= UINT64_C(1099511628211);
            }
            if (swaps == 4) {
                size_t alpha_zero = 0, alpha_positive = 0;
                size_t alpha_opaque = 0, rgb_with_alpha = 0;
                int length;
                for (i = 0; i < bytes; i += 4) {
                    int rgb_present = pixels[i] || pixels[i + 1] ||
                                      pixels[i + 2];
                    if (pixels[i + 3] == 0) ++alpha_zero;
                    else ++alpha_positive;
                    if (pixels[i + 3] == 255) ++alpha_opaque;
                    if (rgb_present && pixels[i + 3] > 0)
                        ++rgb_with_alpha;
                }
                length = snprintf(line, sizeof(line),
                                  "GR86_GL_ALPHA swap=%u pixels=%lu zero=%lu positive=%lu opaque=%lu rgb_with_alpha=%lu\n",
                                  swaps, (unsigned long)(bytes / 4),
                                  (unsigned long)alpha_zero,
                                  (unsigned long)alpha_positive,
                                  (unsigned long)alpha_opaque,
                                  (unsigned long)rgb_with_alpha);
                if (length > 0 && length < (int)sizeof(line))
                    (void)write(STDERR_FILENO, line, (size_t)length);
            }
            i = (size_t)snprintf(line, sizeof(line),
                                 "GR86_GL_BACKBUFFER index=%u nonzero_rgb=%lu fnv=%016llx\n",
                                 swaps, (unsigned long)nonzero,
                                 (unsigned long long)fnv);
            if (i > 0 && i < sizeof(line))
                (void)write(STDERR_FILENO, line, i);
            if (swaps == 4 && getenv("GR86_GL_SAVE_PPM") &&
                strcmp(getenv("GR86_GL_SAVE_PPM"), "1") == 0) {
                FILE *image = fopen("/dev/shmem/capture/gl-backbuffer.ppm", "wb");
                int complete = image != 0;
                if (image) {
                    int y;
                    unsigned char row[1024 * 3];
                    if (fprintf(image, "P6\n%d %d\n255\n", width, height) < 0)
                        complete = 0;
                    for (y = 0; y < height && complete; ++y) {
                        int x;
                        for (x = 0; x < width; ++x) {
                            size_t src = ((size_t)y * width + x) * 4;
                            row[x * 3] = pixels[src];
                            row[x * 3 + 1] = pixels[src + 1];
                            row[x * 3 + 2] = pixels[src + 2];
                        }
                        if (fwrite(row, 1, (size_t)width * 3, image) !=
                            (size_t)width * 3)
                            complete = 0;
                    }
                    if (fclose(image) != 0) complete = 0;
                }
                {
                    int length = snprintf(line, sizeof(line),
                                          "GR86_GL_BACKBUFFER_PPM_WRITTEN=%d\n",
                                          complete);
                    if (length > 0 && length < (int)sizeof(line))
                        (void)write(STDERR_FILENO, line, (size_t)length);
                }
            }
            free(pixels);
        }
    }
    result = original ? original(display, surface) : EGL_FALSE;
    if (result && (swaps == 4 || swaps == 8) &&
        getenv("GR86_SCREEN_READ_WINDOW") &&
        strcmp(getenv("GR86_SCREEN_READ_WINDOW"), "1") == 0) {
        int saved_errno = errno;
        capture_screen_window(swaps);
        errno = saved_errno;
    }
    if (swaps == 0 || swaps == 4) {
        int saved_errno = errno;
        log_window_state(swaps);
        errno = saved_errno;
    }
    if (swaps < 8) {
        char log_line[96];
        int length = snprintf(log_line, sizeof(log_line),
                              "GR86_EGL_SWAP_BUFFERS index=%u result=%d\n",
                              swaps, (int)result);
        if (length > 0 && length < (int)sizeof(log_line))
            (void)write(STDERR_FILENO, log_line, (size_t)length);
    }
    ++swaps;
    return result;
}
