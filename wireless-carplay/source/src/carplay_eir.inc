/* TG1CMM160, libwcm 66a79069db. The verified TEL launcher alone loads
 * this bridge. EIR describes the accessory, independent of any selected
 * phone. Never change scan mode, register RFCOMM, or initiate a write. */
enum { EIR_LIMIT = 240, EIR_PARTIAL = 6, EIR_COMPLETE = 7 };
static const uint8_t carplay_eir_le[16] = {0xd3, 0x1f, 0xbf, 0x50, 0x5d, 0x57, 0x27, 0x97,
                                           0xa2, 0x40, 0x41, 0xcd, 0x48, 0x43, 0x88, 0xec};

typedef void (*eir_writer)(uint8_t, uint8_t, const uint8_t *, void *);
static eir_writer stock_eir_write;

/* Validate the entire input before copying. Only consume zero padding.
 * A zero-length or cleared response must stay cleared. */
static const char *carplay_eir_merge(const uint8_t *src, size_t n, uint8_t out[EIR_LIMIT],
                                     uint8_t *length)
{
    if (!src || !n || n > EIR_LIMIT)
        return "skip";
    size_t end = 0, list = EIR_LIMIT, insert = 0;
    bool found = false;
    while (end < n && src[end]) {
        size_t field = src[end];
        if (field > n - end - 1)
            return "invalid";
        uint8_t type = src[end + 1];
        if (type == EIR_PARTIAL || type == EIR_COMPLETE) {
            if (list != EIR_LIMIT || (field - 1) % 16)
                return "invalid";
            list = end;
            insert = end + 1 + field;
            for (size_t i = end + 2; i < insert; i += 16)
                if (!memcmp(src + i, carplay_eir_le, 16))
                    found = true;
        }
        end += 1 + field;
    }
    for (size_t i = end; i < n; i++)
        if (src[i])
            return "invalid";
    if (!end)
        return "skip";
    if (found)
        return "present";
    size_t total = end + (list == EIR_LIMIT ? 18 : 16);
    if (total > EIR_LIMIT)
        return "full";
    if (list == EIR_LIMIT) {
        memcpy(out, src, end);
        out[end] = 17;
        out[end + 1] = EIR_COMPLETE;
        insert = end + 2;
    } else {
        memcpy(out, src, insert);
        out[list] += 16;
        memcpy(out + insert + 16, src + insert, end - insert);
    }
    memcpy(out + insert, carplay_eir_le, 16);
    if (total < n)
        memset(out + total, 0, n - total);
    *length = (uint8_t)(total < n ? n : total);
    return "added";
}

/* Stock CM calls the immediate-write form. libwcm copies the input into
 * owned 32-byte blocks before queueing. Leave command constructors alone. */
__attribute__((visibility("default"))) void
dm_hci_write_extended_inquiry_response_data(uint8_t fec, uint8_t n, const uint8_t *data, void *dest)
{
    int saved = errno;
    pthread_once(&g_resolve_once, resolve_symbols);
    if (!stock_eir_write)
        _exit(126);
    uint8_t packet[EIR_LIMIT], length = 0;
    const char *result = NULL;
    if (!dest && fec <= 1)
        result = carplay_eir_merge(data, n, packet, &length);
    errno = saved;
    stock_eir_write(fec, length ? length : n, length ? packet : data, dest);
    saved = errno;
    if (result)
        bridge_log("EIR %s in=%u out=%u", result, (unsigned)n, (unsigned)(length ? length : n));
    errno = saved;
}
