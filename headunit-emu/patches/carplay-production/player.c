/* Additive A14 player hook. No radio, owner, or credential is present here. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdbool.h>
#include "../carplay-session/registration.h"

typedef int (*stock_sender)(const int *, const cp_registration *);

/* Initial identification precedes the phone's AA05 authentication result.
 * An optional capability adapter may authorize every Bluetooth registration
 * only when AP start-on-demand, callbacks, and Wi-Fi reply are available.
 * The later 5703 credential sender must require real AA05 and a current AP.
 * The strings and ID must remain valid through the synchronous stock send.
 * Never infer authorization from the record or from LD_PRELOAD alone. */
extern bool gr86_owner_registration(const cp_registration *,
                                    cp_registration_options *);

__attribute__((visibility("default")))
int iAP2ServiceDeviceDiscovered(const int *context, const cp_registration *record)
{
    stock_sender original=(stock_sender)dlsym(RTLD_NEXT,
                                             "iAP2ServiceDeviceDiscovered");
    if (!original || original==iAP2ServiceDeviceDiscovered) return -1;

    cp_registration_options offer={0};
    if (!gr86_owner_registration(record,&offer))
        return original(context,record);

    /* cp_register_via falls back to the original record if construction
     * fails before a send. Its path prevents a second send after a partial
     * extended submission, even when the original sender returns an error. */
    cp_registration_path path;
    return cp_register_via(context,record,&offer,&path,original);
}
