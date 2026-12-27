#ifndef GR86_CREDENTIAL_LINK_H
#define GR86_CREDENTIAL_LINK_H

/* Private protocol between the selected stock iAP2 client and the local AP
 * owner. The socket name contains no vehicle or phone identity. */
#define CP_CREDENTIAL_SOCKET "gr86.a14.ap-owner.v1"
#define CP_AP_READY_SOCKET "gr86.a14.ap-ready.v1"
#define CP_PROJECTION_READY_SOCKET "gr86-a14-projection-ready"
#define CP_CREDENTIAL_MAGIC "G86W"
enum {
    CP_CREDENTIAL_REQUEST_BYTES = 34,
    CP_CREDENTIAL_RESPONSE_BYTES = 46,
    CP_CREDENTIAL_ACK_BYTES = 27,
    CP_CREDENTIAL_RESPONSE_MAX = 46 + 32 + 63
};

#endif
