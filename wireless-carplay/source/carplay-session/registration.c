#include "registration.h"

extern int iAP2ServiceDeviceDiscovered(const int *, const cp_registration *);

typedef struct {
    const int *context;
    cp_registration_path path;
    int result;
    cp_registration_sender send;
} submission;

static bool submit_extended(const cp_registration *view, void *user)
{
    submission *s = user;
    if (s->path != CP_REGISTRATION_UNSENT)
        return false;
    /* Record the attempt before entering the factory multi-record sender.
     * Even a failure may have written the first part of the registration. */
    s->path = CP_REGISTRATION_EXTENDED;
    s->result = s->send(s->context, view);
    return s->result == 0;
}

int cp_register_accessory(const int *context, const cp_registration *stock,
                          const cp_registration_options *options, cp_registration_path *path)
{
    return cp_register_via(context, stock, options, path, iAP2ServiceDeviceDiscovered);
}

int cp_register_via(const int *context, const cp_registration *stock,
                    const cp_registration_options *options, cp_registration_path *path,
                    cp_registration_sender send)
{
    if (path)
        *path = CP_REGISTRATION_UNSENT;
    if (!send || !context || !stock || !stock->configuration || !stock->accessory)
        return -1;
    submission s = {context, CP_REGISTRATION_UNSENT, -1, send};
    if (options && options->ap_supported && options->callbacks_installed &&
        options->wifi_reply_supported)
        cp_with_wireless_setup(stock, options->identifier, options->name, submit_extended, &s);
    if (s.path == CP_REGISTRATION_UNSENT) {
        s.path = CP_REGISTRATION_STOCK;
        s.result = send(context, stock);
    }
    if (path)
        *path = s.path;
    return s.result;
}
