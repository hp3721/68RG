#include "session.h"
#include <string.h>

typedef struct {
    uint64_t token;
    uint64_t peer;
    cp_phase phase;
    unsigned flags;
    bool claimed;
} state;

typedef char state_fits[(sizeof(state) <= sizeof(cp_session)) ? 1 : -1];

/* Copy instead of casting caller storage, avoiding alignment and aliasing
 * requirements. No allocation, thread, clock or transport dependencies. */
static state load(const cp_session *s)
{
    state st;
    memcpy(&st, s->opaque, sizeof st);
    return st;
}

static cp_action save(cp_session *s, state st, cp_action action)
{
    memcpy(s->opaque, &st, sizeof st);
    return action;
}

cp_phase cp_state(const cp_session *s)
{
    return load(s).phase;
}

bool cp_discovering_for(const cp_session *s, uint64_t token, uint64_t peer)
{
    if (!s || !token || !peer)
        return false;
    state st = load(s);
    return st.phase == CP_DISCOVERING && st.token == token && st.peer == peer;
}

bool cp_connecting_for(const cp_session *s, uint64_t token, uint64_t peer)
{
    if (!s || !token || !peer)
        return false;
    state st = load(s);
    return st.phase == CP_CONNECTING && st.token == token && st.peer == peer;
}

bool cp_active_for(const cp_session *s, uint64_t token, uint64_t peer)
{
    if (!s || !token || !peer)
        return false;
    state st = load(s);
    return st.phase == CP_ACTIVE && st.token == token && st.peer == peer;
}

bool cp_waiting_for(const cp_session *s, uint64_t token, uint64_t peer)
{
    if (!s || !token || !peer)
        return false;
    state st = load(s);
    return st.phase == CP_WAITING && st.token == token && st.peer == peer;
}

uint64_t cp_begin(cp_session *s, uint64_t peer, bool wired_active)
{
    state st = load(s);
    if (!peer || wired_active || st.phase != CP_IDLE || st.token == UINT64_MAX)
        return 0;
    st.token++;
    st.peer = peer;
    st.phase = CP_WAITING;
    st.flags = 0;
    st.claimed = false;
    save(s, st, CP_NONE);
    return st.token;
}

static cp_action release(cp_session *s, state st)
{
    st.phase = CP_IDLE;
    st.peer = 0;
    st.flags = 0;
    return save(s, st, CP_RELEASE);
}

bool cp_reply_claimed_for(const cp_session *s, uint64_t token, uint64_t peer)
{
    if (!s || !token || !peer)
        return false;
    state st = load(s);
    return st.phase == CP_REPLY_PENDING && st.claimed && st.token == token && st.peer == peer;
}

bool cp_claim_reply(cp_session *s, uint64_t token, uint64_t peer)
{
    state st = load(s);
    if (st.token != token || st.peer != peer || st.phase != CP_REPLY_PENDING || st.claimed)
        return false;
    st.claimed = true;
    save(s, st, CP_NONE);
    return true;
}

cp_action cp_timeout(cp_session *s, uint64_t token, cp_phase expected)
{
    state st = load(s);
    if (st.token != token || st.phase != expected || st.phase == CP_IDLE || st.phase == CP_ACTIVE)
        return CP_NONE;
    return release(s, st);
}

cp_action cp_handle(cp_session *s, uint64_t token, uint64_t peer, cp_event event)
{
    enum { NATIVE = 1, PHONE = 2, AP = 4, REQUEST = 8, BT_DROPPED = 16 };
    state st = load(s);
    cp_action action = CP_NONE;
    if (st.phase == CP_IDLE || token != st.token || peer != st.peer)
        return CP_NONE;
    switch (event) {
        case CP_DENIED:
        case CP_FAILED:
        case CP_ENDED:
            return release(s, st);
        case CP_WIRED_WON:
            return st.phase == CP_ACTIVE ? CP_NONE : release(s, st);
        case CP_NATIVE_APPROVED:
            st.flags |= NATIVE;
            break;
        case CP_PHONE_ENABLED:
            st.flags |= PHONE;
            break;
        case CP_AP_READY:
            st.flags |= AP;
            break;
        case CP_WIFI_REQUEST:
            st.flags |= REQUEST;
            break;
        case CP_REPLY_SENT:
            if (st.phase == CP_REPLY_PENDING && st.claimed) {
                st.phase = CP_DISCOVERING;
                action = CP_WATCH_DISCOVERY;
            }
            break;
        case CP_BONJOUR_FOUND:
            if (st.phase == CP_DISCOVERING) {
                st.phase = CP_CONNECTING;
                action = CP_WATCH_CONNECTION;
            }
            break;
        case CP_SESSION_STARTED:
            if (st.phase == CP_CONNECTING)
                st.phase = CP_ACTIVE;
            break;
        case CP_DISABLE_BT:
            if (st.phase == CP_ACTIVE && !(st.flags & BT_DROPPED)) {
                st.flags |= BT_DROPPED;
                action = CP_DROP_PEER_BT;
            }
            break;
        default:
            return CP_NONE;
    }
    if (st.phase == CP_WAITING && st.flags == (NATIVE | PHONE | AP | REQUEST)) {
        st.phase = CP_REPLY_PENDING;
        action = CP_REPLY_WIFI;
    }
    return save(s, st, action);
}
