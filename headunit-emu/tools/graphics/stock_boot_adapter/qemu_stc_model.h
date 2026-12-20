/* New, disposable QEMU board settings only. No updater hooks, arbitrary
 * input files, serial numbers, VINs, account fields or writable device paths.
 * The synthetic data disk, the matching helper, and the QNX VM adapter must
 * all be present. The observer in the default build has no provisioning code. */
#ifndef GR86_QEMU_STC_MODEL_H
#define GR86_QEMU_STC_MODEL_H
#include <sys/stat.h>

static void provision_qemu_model(void) {
    static unsigned once;
    static const char key[] = "IMMEDIATE_stc_paramindata";
    /* 176-byte STC slot 2. Keep the stock default grade, destination and car
     * type. The five packed decimal bytes represent the public model of a
     * GR86 receiver, independently of the serial number of any real unit. */
    static const unsigned char model[176] = {
        [164] = 2, 1, 8, 0,
        [168] = 0x46, 0x87, 0x00, 0x47, 0x85
    };
    typedef int (*read_t)(unsigned, const char *, void *, unsigned);
    typedef int (*write_t)(unsigned, const char *, const void *, unsigned);
    read_t get;
    write_t put;
    unsigned char check[sizeof(model)];
    struct stat s;
    int result;
    if (__sync_lock_test_and_set(&once, 1)) return;
    if (stat("/data/gr86-scratch-ready", &s) || !S_ISREG(s.st_mode) || s.st_size ||
        stat("/dev/shmem/loaderfat/adapter/qemu-tg1cmm", &s) ||
        !S_ISREG(s.st_mode) || s.st_size != 0 ||
        access("/dev/shmem/loaderfat/vmware/libgr86-meter-egl2-probe.so", F_OK)) {
        record(STC_BOARD_SCOPE, -1);
        return;
    }
    record(STC_BOARD_SCOPE, 1);
    get = (read_t)dlsym(RTLD_NEXT, "pdm_read");
    put = (write_t)dlsym(RTLD_NEXT, "pdm_write");
    if (!get || !put) {
        record(STC_BOARD_EMPTY, -1);
        return;
    }
    memset(check, 0, sizeof(check));
    if (get(1, key, check, sizeof(check)) == 0) {
        record(STC_BOARD_EMPTY, 0);
        return;
    }
    record(STC_BOARD_EMPTY, 1);
    result = put(1, key, model, sizeof(model));
    record(STC_BOARD_INITIAL, result == 0 ? 1 : -1);
    if (result) return;
    memset(check, 0, sizeof(check));
    result = get(1, key, check, sizeof(check));
    record(STC_BOARD_READBACK, (!result && !memcmp(check, model, sizeof(model))) ? 1 : -1);
}
#endif
