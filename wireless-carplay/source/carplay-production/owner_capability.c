/* Optional capability-level adapter. The normal production build continues
 * to link owner_disabled.c, so this file cannot enable a live player. */
#include "owner_capability.h"
#include "../carplay-session/registration.h"
#include <string.h>

__attribute__((weak)) bool gr86_read_registration_readiness(gr86_registration_readiness *out)
{
    (void)out;
    return false;
}

bool gr86_owner_registration(const cp_registration *record, cp_registration_options *offer)
{
    if (!record || !record->configuration || !record->accessory || !offer)
        return false;

    gr86_registration_readiness ready = {0};
    if (!gr86_read_registration_readiness(&ready) || !ready.ap_start_available ||
        !ready.callbacks_installed || !ready.wifi_reply_available || !ready.wireless_id)
        return false;

    uint32_t transport = 0;
    memcpy(&transport, (const uint8_t *)record->configuration + 8, sizeof transport);
    if (transport != CP_IAP2_BLUETOOTH)
        return false;

    /* The A14 player has both legacy and modern Bluetooth entries. The
     * service IPC sender reads the modern entry at +0x108. The builder
     * checks its full layout before sending. Reject the visible collision
     * and an already-present wireless component here as well. */
    const cp_accessory *a = record->accessory;
    if (a->wireless.values || a->wireless.count)
        return false;
    cp_id_field bt, id;
    memcpy(&bt, a->preceding + 0x108, sizeof bt);
    if (bt.count != 1 || !bt.values)
        return false;
    memcpy(&id, (const uint8_t *)bt.values + 0x10, sizeof id);
    if (id.count != 1 || !id.values)
        return false;
    uint16_t existing = 0;
    memcpy(&existing, id.values, sizeof existing);
    if (existing == ready.wireless_id)
        return false;

    /* Same accessory capability may be declared to multiple phones. Actual
     * 5702 subscription/5703 reply will bind to one selected local ID. */
    *offer = (cp_registration_options){.identifier = ready.wireless_id,
                                       .name = "GR86Wireless",
                                       .ap_supported = true,
                                       .callbacks_installed = true,
                                       .wifi_reply_supported = true};
    return true;
}
