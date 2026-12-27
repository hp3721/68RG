/* A14 shares its format table between sessions. Keep the existing Main
 * and Alternate entries. Only fill a missing MainHigh media output.
 * The plugin returns the config mask shifted left two bits. */
#include <unistd.h>
enum { MAIN_HIGH = 102 };
static const uint64_t aac_lc_stereo_48khz = UINT64_C(0x800000);

static void audio_event(const char *message)
{
    ssize_t written = write(STDERR_FILENO, message, strlen(message));
    (void)written;
}

static bool aac_available(void)
{
    int (*initialized)(void) = dlsym(RTLD_NEXT, "gst_is_initialized");
    void *(*find_factory)(const char *) = dlsym(RTLD_NEXT, "gst_element_factory_find");
    void (*unref)(void *) = dlsym(RTLD_NEXT, "gst_object_unref");
    if (!initialized || !initialized() || !find_factory || !unref)
        return false;
    void *decoder = find_factory("beepdec");
    if (!decoder)
        decoder = find_factory("sasken_eaacdec");
    if (!decoder)
        return false;
    unref(decoder);
    return true;
}
PUBLIC uint64_t APSAudioSessionGetSupportedFormats(int type, const void *purpose)
{
    __typeof__(&APSAudioSessionGetSupportedFormats) next =
        dlsym(RTLD_NEXT, "APSAudioSessionGetSupportedFormats");
    if (!next)
        return 0;
    uint64_t formats = next(type, purpose);
    if (type != MAIN_HIGH || !purpose || formats)
        return formats;
    int saved = errno;
    unsigned char (*text)(const void *, char *, long, uint32_t) =
        dlsym(RTLD_NEXT, "CFStringGetCString");
    char label[32] = {0};
    if (text && text(purpose, label, sizeof label, 0x08000100) && !strcmp(label, "media")) {
        if (aac_available()) {
            formats = aac_lc_stereo_48khz;
            audio_event("GR86 audio mainhigh=aac48\n");
        } else
            audio_event("GR86 audio mainhigh=decoder_unavailable\n");
    }
    errno = saved;
    return formats;
}

/* Retain the stock converter, resource arbitration and ALSA output.
 * The configured decoder name may be absent from this image. */
PUBLIC void *gst_element_factory_make(const char *factory, const char *name)
{
    __typeof__(&gst_element_factory_make) next = dlsym(RTLD_NEXT, "gst_element_factory_make");
    if (!next)
        return NULL;
    void *element = next(factory, name);
    if (factory && name && !strcmp(factory, "beepdec") && !strcmp(name, "Audiocodec")) {
        if (!element)
            element = next("sasken_eaacdec", name);
        int saved = errno;
        if (element)
            audio_event("GR86 audio aac_decoder=created\n");
        else
            audio_event("GR86 audio aac_decoder=failed\n");
        errno = saved;
    }
    return element;
}
