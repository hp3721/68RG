/* Read-only QNX 7 Screen display inventory for the A14 dual-display guest. */
#include <screen/screen.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

static int failure(const char *stage)
{
    fprintf(stderr, "GR86_SCREEN_DISPLAY_INVENTORY_FAIL stage=%s errno=%d\n",
            stage, errno);
    return 1;
}

int main(void)
{
    screen_context_t context = NULL;
    screen_display_t *displays = NULL;
    int count = 0;
    int cid = 0, meter = 0;
    int result = 1;

    if (screen_create_context(&context, SCREEN_APPLICATION_CONTEXT) != 0)
        return failure("create_context");
    if (screen_get_context_property_iv(context, SCREEN_PROPERTY_DISPLAY_COUNT,
                                       &count) != 0 || count < 1 || count > 8) {
        failure("display_count");
        goto done;
    }
    displays = calloc((size_t)count, sizeof(*displays));
    if (!displays) {
        failure("calloc");
        goto done;
    }
    if (screen_get_context_property_pv(context, SCREEN_PROPERTY_DISPLAYS,
                                       (void **)displays) != 0) {
        failure("displays");
        goto done;
    }
    printf("GR86_SCREEN_DISPLAY_COUNT=%d\n", count);
    for (int index = 0; index < count; ++index) {
        int id = -1;
        int size[2] = {0, 0};
        if (screen_get_display_property_iv(displays[index], SCREEN_PROPERTY_ID,
                                           &id) != 0 ||
            screen_get_display_property_iv(displays[index], SCREEN_PROPERTY_SIZE,
                                           size) != 0) {
            failure("display_properties");
            goto done;
        }
        printf("GR86_SCREEN_DISPLAY id=%d width=%d height=%d\n",
               id, size[0], size[1]);
        if (id == 1 && size[0] == 1600 && size[1] == 480)
            cid = 1;
        if (id == 2 && size[0] == 480 && size[1] == 272)
            meter = 1;
    }
    if (count == 2 && cid && meter) {
        puts("GR86_SCREEN_STOCK_DUAL_GEOMETRY=1");
        result = 0;
    } else {
        puts("GR86_SCREEN_STOCK_DUAL_GEOMETRY=0");
    }
done:
    free(displays);
    screen_destroy_context(context);
    return result;
}
