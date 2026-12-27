/* Reconcile only after the native handler commits its state. Never
 * synthesize a success, sleep, spin or call another task directly. */
#define CP_WRAP(task, off)                                                                         \
    ADMISSION_EXPORT void WCM_##task##_Handler(void **ctx)                                         \
    {                                                                                              \
        CP_INIT(native_##task);                                                                    \
        errno = saved;                                                                             \
        native_##task(ctx);                                                                        \
        saved = errno;                                                                             \
        if (cp_wcm && atomic_load(&cp_wait_signal))                                                \
            cp_event(0, CP_TASK_DONE);                                                             \
        errno = saved;                                                                             \
    }
CP_TASKS(CP_WRAP)
#undef CP_WRAP
#undef CP_TASKS

/* A command for another phone must never cancel this peer's intent.
 * Both pinned host handlers take the BD address from request offset 15. */
static void cp_stop_request(void *ctx)
{
    uint8_t *m = NULL;
    if (ctx)
        memcpy(&m, (uint8_t *)ctx + 0x30, 8);
    if (!m || m[2] < 6)
        return;
    cp_event((uint64_t)m[15] << 56 | (uint64_t)m[16] << 48 | (uint64_t)m[17] << 32 |
                 (uint64_t)m[18] << 16 | (uint64_t)m[19] << 8 | m[20],
             CP_STOP);
}
ADMISSION_EXPORT void wcm_iap_Req_Iap_Cancel_Conn(void *ctx)
{
    CP_INIT(cp_cancel_native);
    if (cp_wcm)
        cp_stop_request(ctx);
    errno = saved;
    cp_cancel_native(ctx);
}
ADMISSION_EXPORT void wcm_iap_Req_Iap_Disconnect(void *ctx)
{
    CP_INIT(cp_disconnect_native);
    if (cp_wcm)
        cp_stop_request(ctx);
    errno = saved;
    cp_disconnect_native(ctx);
}
