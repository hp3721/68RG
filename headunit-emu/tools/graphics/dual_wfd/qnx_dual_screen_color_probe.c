/* Emulator-only QNX Screen color-post client for a specified genuine display.
 * No factory readiness markers, firmware edits, or synthetic Screen state.
 */
#define _QNX_SOURCE 1
#include <screen/screen.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static int fail(const char *stage, int id) {
    fprintf(stderr, "GR86_DUAL_COLOR_FAIL id=%d stage=%s errno=%d\n",
            id, stage, errno);
    return 1;
}

int main(int argc, char **argv) {
    screen_context_t context = NULL;
    screen_display_t displays[8] = {0}, display = NULL;
    screen_window_t window = NULL;
    screen_buffer_t buffers[2] = {NULL, NULL};
    void *pixels = NULL;
    int count = 0, id, display_id, found = 0;
    int size[2], rect[4], stride, usage = SCREEN_USAGE_WRITE;
    int format = SCREEN_FORMAT_RGBX8888, visible = 1;
    uint64_t hash = UINT64_C(14695981039346656037);
    int x, y, i;
    if (argc != 2 || (argv[1][0] != '1' && argv[1][0] != '2') ||
        argv[1][1] != '\0') {
        fputs("usage: qnx_dual_screen_color_probe 1|2\n", stderr);
        return 2;
    }
    id = argv[1][0] - '0';
    size[0] = id == 1 ? 1600 : 480;
    size[1] = id == 1 ? 480 : 272;
    rect[0] = rect[1] = 0;
    rect[2] = size[0]; rect[3] = size[1];
    if (screen_create_context(&context, SCREEN_APPLICATION_CONTEXT) != 0)
        return fail("create_context", id);
    if (screen_get_context_property_iv(context, SCREEN_PROPERTY_DISPLAY_COUNT,
                                       &count) != 0)
        return fail("display_count", id);
    if (count != 2 || count > 8) {
        fprintf(stderr, "GR86_DUAL_COLOR_FAIL id=%d stage=display_count value=%d\n",
                id, count);
        return 1;
    }
    if (screen_get_context_property_pv(context, SCREEN_PROPERTY_DISPLAYS,
                                       (void **)displays) != 0)
        return fail("displays", id);
    for (i = 0; i < count; ++i) {
        if (screen_get_display_property_iv(displays[i], SCREEN_PROPERTY_ID,
                                           &display_id) != 0)
            return fail("display_id", id);
        if (display_id == id) { display = displays[i]; ++found; }
    }
    if (found != 1) return fail("target_display_missing", id);
    if (screen_create_window(&window, context) != 0)
        return fail("create_window", id);
    if (screen_set_window_property_pv(window, SCREEN_PROPERTY_DISPLAY,
                                      (void **)&display) != 0)
        return fail("set_display", id);
    if (screen_set_window_property_iv(window, SCREEN_PROPERTY_USAGE,
                                      &usage) != 0)
        return fail("set_usage", id);
    if (screen_set_window_property_iv(window, SCREEN_PROPERTY_FORMAT,
                                      &format) != 0)
        return fail("set_format", id);
    if (screen_set_window_property_iv(window, SCREEN_PROPERTY_SIZE,
                                      size) != 0)
        return fail("set_size", id);
    if (screen_set_window_property_iv(window, SCREEN_PROPERTY_BUFFER_SIZE,
                                      size) != 0)
        return fail("set_buffer_size", id);
    if (screen_set_window_property_iv(window, SCREEN_PROPERTY_VISIBLE,
                                      &visible) != 0)
        return fail("set_visible", id);
    if (screen_create_window_buffers(window, 2) != 0)
        return fail("create_buffers", id);
    if (screen_get_window_property_pv(window, SCREEN_PROPERTY_RENDER_BUFFERS,
                                      (void **)buffers) != 0 || !buffers[0])
        return fail("render_buffers", id);
    if (screen_get_buffer_property_pv(buffers[0], SCREEN_PROPERTY_POINTER,
                                      &pixels) != 0 || !pixels)
        return fail("buffer_pointer", id);
    if (screen_get_buffer_property_iv(buffers[0], SCREEN_PROPERTY_STRIDE,
                                      &stride) != 0 || stride < size[0] * 4)
        return fail("buffer_stride", id);
    for (y = 0; y < size[1]; ++y) {
        uint32_t *row = (uint32_t *)((uint8_t *)pixels + (size_t)y * stride);
        for (x = 0; x < size[0]; ++x) {
            uint32_t pixel;
            if (id == 1)
                pixel = x < size[0] / 2 ? UINT32_C(0x00ff0000) :
                                          UINT32_C(0x0000ff00);
            else
                pixel = x < size[0] / 2 ? UINT32_C(0x00ff00ff) :
                                          UINT32_C(0x0000ffff);
            if (y >= size[1] / 2 && y < size[1] / 2 + 8)
                pixel = id == 1 ? UINT32_C(0x000000ff) :
                                  UINT32_C(0x00ffff00);
            row[x] = pixel;
            hash ^= pixel;
            hash *= UINT64_C(1099511628211);
        }
    }
    if (screen_post_window(window, buffers[0], 1, rect,
                           SCREEN_WAIT_IDLE) != 0)
        return fail("post_window", id);
    if (screen_flush_context(context, SCREEN_WAIT_IDLE) != 0)
        return fail("flush_context", id);
    printf("GR86_DUAL_COLOR_POSTED id=%d width=%d height=%d hash=%016" PRIx64 "\n",
           id, size[0], size[1], hash);
    fflush(stdout);
    for (;;) pause();
}
