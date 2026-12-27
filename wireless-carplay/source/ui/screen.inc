/* Pinned A14. Observe the composite notifications already delivered to
 * carplay_ps. Only the UI worker calls the factory accessors. */
#include <poll.h>
struct screen_info {
    unsigned char request[0x208];
    int kind;
    int trailing;
};
struct mode_changes {
    uint8_t screen[4], audio[4], speech, phone, nav, pad;
};
_Static_assert(sizeof(struct screen_info) == 0x210 && sizeof(struct mode_changes) == 12,
               "A14 screen and ModeChanges ABI");
struct screen_api {
    instance_fn accessor, composite, machine, info;
    void (*get_mode)(void *, uint8_t *);
    void (*get_connection)(void *, int *);
    void (*get_info)(void *, struct screen_info *);
    void (*get_borrows)(void *, int *);
    void (*get_disclaimer)(void *, bool *);
    int (*release)(void *, const struct mode_changes *);
};
static struct screen_api display;
static void screen_symbols(void)
{
#define LOOKUP(field, name) display.field = dlsym(RTLD_DEFAULT, name)
    LOOKUP(accessor, "_ZN23CCarplayAccessorCarplay11GetInstanceEv");
    LOOKUP(composite, "_ZN24CCarplayAccessorDataInfo11GetInstanceEv");
    LOOKUP(machine, "_ZN26CCarplayScreenStateMachine11GetInstanceEv");
    LOOKUP(info, "_ZN22CCarplayScreenDataInfo11GetInstanceEv");
    LOOKUP(get_mode,
           "_ZN24CCarplayAccessorDataInfo19GetCurrentModeStateERN4adit7carplay9ModeStateE");
    LOOKUP(get_connection, "_ZN24CCarplayAccessorDataInfo18GetConnectionStateEP14E_ACTIVE_STATE");
    LOOKUP(get_info,
           "_ZN22CCarplayScreenDataInfo17GetCurrentReqInfoER28S_CARPLAY_SCREEN_CHANGE_INFO");
    LOOKUP(get_borrows, "_ZN16CCarplayDataInfo20GetScreenBorrowCountERi");
    LOOKUP(get_disclaimer, "_ZN16CCarplayDataInfo18GetDisclaimerStateERb");
    LOOKUP(release,
           "_ZN23CCarplayAccessorCarplay18ChangeResourceModeEPN4adit7carplay11ModeChangesE");
#undef LOOKUP
}
/* Composite START and the authenticated AP lifetime can arrive in either
 * order. Invalidate a pending snapshot on every relevant callback. */
enum screen_phase { CLOSED, WAIT_MODE, PENDING_MODE, FINISHED };
static pthread_mutex_t screen_lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
    uint64_t revision;
    enum screen_phase phase;
} screen;
static void screen_event(uint16_t event)
{
    pthread_mutex_lock(&screen_lock);
    ++screen.revision;
    switch (event) {
        case 0x4004:
            if (screen.phase == CLOSED)
                screen.phase = WAIT_MODE;
            break;
        case 0x4001:
            if (screen.phase == WAIT_MODE)
                screen.phase = PENDING_MODE;
            break;
        case 0x3001:
        case 0x3002:
        case 0x4008:
            if (screen.phase != CLOSED)
                screen.phase = FINISHED;
            break;
        default:
            screen.phase = CLOSED;
            break;
    }
    pthread_mutex_unlock(&screen_lock);
}
static bool screen_eligible(uint64_t generation, int media)
{
    struct pollfd p = {media, POLLIN, 0};
    return generation && generation == owner && !wired && !usb_candidate &&
           gr86_handover_attached() && media >= 0 && poll(&p, 1, 0) == 0;
}
void gr86_screen_step(uint64_t generation, int media)
{
    pthread_mutex_lock(&screen_lock);
    bool pending = screen.phase == PENDING_MODE;
    uint64_t revision = screen.revision;
    pthread_mutex_unlock(&screen_lock);
    if (!pending || !screen_eligible(generation, media))
        return;
    if (!display.accessor || !display.composite || !display.machine || !display.info ||
        !display.get_mode || !display.get_connection || !display.get_info || !display.get_borrows ||
        !display.get_disclaimer || !display.release)
        return;
    void *composite = display.composite(), *machine = display.machine(), *info = display.info();
    void *data = api.data(), *usb = api.usb(), *accessor = display.accessor();
    if (!composite || !machine || !info || !data || !usb || !accessor)
        return;
    int connected = 0, borrows = -1;
    uint8_t mode[6] = {0};
    display.get_connection(composite, &connected);
    display.get_mode(composite, mode);
    /* A14 accessory=1, controller=2. Once the controller has the screen,
     * a later return to Home must not cause an automatic relaunch. */
    if (connected != 1 || (mode[0] != 1 && mode[0] != 2))
        return;
    if (mode[0] == 1) {
        bool disclaimer = true;
        struct screen_info current = {0};
        int usb_state = api.state(usb);
        if (usb_state == 6 || usb_state == 7 || api.state(machine) != 5)
            return;
        display.get_info(info, &current);
        display.get_borrows(data, &borrows);
        display.get_disclaimer(data, &disclaimer);
        /* Same categories as RequestCarPlayNotification result 2 (58a526).
         * Never release borrowed screens, the disclaimer or an unknown mode. */
        if (current.kind < 1 || current.kind > 8 || !(0x1e2u & (1u << current.kind)) ||
            borrows != 0 || disclaimer)
            return;
    }
    pthread_mutex_lock(&screen_lock);
    bool claim = screen.phase == PENDING_MODE && screen.revision == revision &&
                 screen_eligible(generation, media);
    if (claim)
        screen.phase = FINISHED;
    pthread_mutex_unlock(&screen_lock);
    if (!claim || mode[0] != 1)
        return;

    /* Factory 0x4105 -> ModeChanges2AirPlay. Only relinquish MainScreen.
     * The original 0x4001/0x3001/0x4008 path owns all transitions.
     * A failed submission leaves the ordinary Home menu available. */
    struct mode_changes untake = {.screen = {2}};
    if (screen_eligible(generation, media))
        (void)display.release(accessor, &untake);
}
