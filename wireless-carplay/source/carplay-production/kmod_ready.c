/* Readiness correction for the A14 USB kmodule_loader ONLY.
 * Its stock graph builder skips every nonnegative initstate, including COMING
 * and GOING. Never let those transient states satisfy a dependency.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>

struct kmod_module;
typedef int (*state_fn)(const struct kmod_module *);
typedef int (*insert_fn)(struct kmod_module *, unsigned int, const char *);
#define GR86_KMOD_WAIT_MS 5000

static void fail(void)
{
    static const char message[] = "GR86_USB_MODULE state=readiness_failed\n";
    ssize_t written = write(2, message, sizeof(message) - 1);
    (void)written;
    /* A negative get_initstate result means 'load it' to the stock caller.
     * Returning a timeout there would allow dependents through its graph.
     * Stop this oneshot with failure instead of manufacturing readiness. */
    _exit(2);
}

static int ready(const struct kmod_module *module, state_fn original)
{
    int state = original(module);
    if (state != 2 && state != 3)
        return state;
    struct timespec start, now, pause = {0, 10000000};
    if (clock_gettime(CLOCK_MONOTONIC, &start))
        fail();
    do {
        if (clock_gettime(CLOCK_MONOTONIC, &now))
            fail();
        long long elapsed =
            (now.tv_sec - start.tv_sec) * 1000LL + (now.tv_nsec - start.tv_nsec) / 1000000LL;
        if (elapsed >= GR86_KMOD_WAIT_MS)
            fail();
        if (nanosleep(&pause, 0) && errno != EINTR)
            fail();
        state = original(module);
    } while (state == 2 || state == 3);
    return state;
}

__attribute__((visibility("default"))) int
kmod_module_get_initstate(const struct kmod_module *module)
{
    state_fn original = (state_fn)dlsym(RTLD_NEXT, "kmod_module_get_initstate");
    if (!original)
        fail();
    return ready(module, original);
}

__attribute__((visibility("default"))) int
kmod_module_insert_module(struct kmod_module *module, unsigned int flags, const char *options)
{
    insert_fn original = (insert_fn)dlsym(RTLD_NEXT, "kmod_module_insert_module");
    state_fn state = (state_fn)dlsym(RTLD_NEXT, "kmod_module_get_initstate");
    if (!original || !state)
        fail();
    int result = original(module, flags, options);
    if (result != -EEXIST)
        return result;
    /* Another loader can win after our initial state check. Stock treats
     * EEXIST as success; only preserve that behavior once it really is ready. */
    int current = ready(module, state);
    return current == 0 || current == 1 ? result : -EIO;
}
