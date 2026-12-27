/* The wired control path calls this after approval, including remembered
 * choices. A cable or a passive CM device list alone is not a takeover. */
static atomic_uint_fast64_t usb_request;
HO_EXPORT int libcm_Est_CpSession(uint32_t device, int app)
{
    int (*next)(uint32_t, int) = dlsym(RTLD_NEXT, "libcm_Est_CpSession");
    if (!next)
        return -1;
    uint64_t current = owner;
    int result = next(device, app);
    int saved = errno;
    if (!result && app == 1 && current && current == owner && !wired && cm_live && control_live) {
        usb_request = current;
        changed();
    }
    errno = saved;
    return result;
}
