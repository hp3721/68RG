/* Incremental control TLVs. No payload retention or transport decisions.
 * Serial and Bluetooth fields are folded into six bytes for equality only. */
struct id_stream {
    unsigned count, size, length;
    unsigned left, nested, tag, field, word, part, mask;
    uint64_t local, serial;
    unsigned tags;
    bool serial_ok;
};
static bool bt_text_byte(uint64_t *out, unsigned i, unsigned b)
{
    if (i == 17)
        return !b;
    if (i % 3 == 2)
        return b == ':';
    if (b >= '0' && b <= '9')
        b -= '0';
    else if ((b | 32) >= 'a' && (b | 32) <= 'f')
        b = (b | 32) - 'a' + 10;
    else
        return false;
    *out |= (uint64_t)b << (8 * (i / 3) + (i % 3 ? 0 : 4));
    return true;
}
static void id_message_bit(struct id_stream *s)
{
    if (s->tag == 6) {
        if (s->word == 0x4301)
            s->mask |= 512;
        if (s->word == 0x5703)
            s->mask |= 1;
    } else {
        if (s->word == 0x4300)
            s->mask |= 1024;
        if (s->word == 0x5702)
            s->mask |= 2;
        if (s->word == 0x4e0d)
            s->mask |= 4;
        if (s->word == 0x4e0e)
            s->mask |= 8;
    }
}
static bool id_tlv(struct id_stream *s, unsigned byte)
{
    if (!s->left) {
        s->word = (s->word << 8 | byte) & 65535;
        if (++s->part == 2) {
            if (s->word < 4 || s->word > s->size - s->count + 1)
                return false;
            s->length = s->word;
        }
        if (s->part == 4) {
            s->part = 0;
            s->tag = s->word;
            s->left = s->length - 4;
            if (s->tag == 3 || s->tag == 6 || s->tag == 7 || s->tag == 17 || s->tag == 24) {
                if (s->tags & (1u << s->tag))
                    return false;
                s->tags |= 1u << s->tag;
            }
            if (s->tag == 3)
                s->serial_ok = s->left == 18;
            if ((s->tag == 6 || s->tag == 7) && (s->left & 1))
                return false;
            if (s->tag == 20 && s->left)
                s->mask |= 128;
            if (s->tag == 24)
                s->mask |= 16;
        }
    } else if (s->tag == 3) {
        if (s->serial_ok)
            s->serial_ok = bt_text_byte(&s->serial, 18 - s->left, byte);
        --s->left;
    } else if (s->tag == 6 || s->tag == 7) {
        s->word = (s->word << 8 | byte) & 65535;
        if (!(--s->left & 1))
            id_message_bit(s);
    } else if (s->tag == 17 || s->tag == 24) {
        if (s->nested) {
            if (s->tag == 17 && s->field == 3) {
                s->local |= (uint64_t)byte << (8 * (6 - s->nested));
                if (s->nested == 1 && (!s->local || s->local == 0xffffffffffffULL))
                    return false;
            }
            s->nested--;
        } else {
            s->word = (s->word << 8 | byte) & 65535;
            if (++s->part == 2) {
                if (s->word < 4 || s->word > s->left + 1)
                    return false;
                s->length = s->word;
            }
            if (s->part == 4) {
                s->part = 0;
                s->field = s->word;
                s->nested = s->length - 4;
                if (s->tag == 17 && s->field == 3) {
                    if (s->nested != 6 || s->mask & 2048)
                        return false;
                    s->mask |= 2048;
                }
                if (s->tag == 24 && s->field == 2)
                    s->mask |= 32;
                if (s->tag == 24 && s->field == 4)
                    s->mask |= 64;
            }
        }
        if (!--s->left && (s->part || s->nested))
            return false;
    } else
        s->left--;
    return true;
}
/* A control message can span multiple checksummed iAP2 link packets.
 * A link packet may itself arrive in many SPP buffers. Commit metadata
 * only after validating the final link checksum. */
struct id_message {
    unsigned count, size, code;
    uint8_t prefix[6], session, seq;
    struct id_stream fields;
    bool malformed;
};
struct id_result {
    unsigned code, detail;
    uint64_t local, serial;
};
struct bt_stream {
    unsigned count, size, sum, used;
    uint8_t header[9], channel;
    struct id_message msg;
    struct id_result pending[8];
};
static struct bt_stream id_tx, id_rx;
static uint64_t id_serial;
static uint32_t id_link;
static bool id_known;
static uint8_t id_channel;
static atomic_bool id_gap;
enum {
    BT_BOUND = 0x26600,
    BT_BAD = 0x26601,
    BT_LINK = 0x26602,
    BT_ENROLL = 0x26700,
    BT_ACCEPTED = 1,
    BT_IDENTIFIERS = 2,
    BT_AVAILABLE = 4,
    BT_REJECTED = 8,
    BT_RESTART = 16
};
static void id_clear(void)
{
    atomic_store(&local_advertised, 0);
    id_serial = 0;
}
static void id_new_link(bool report)
{
    id_clear();
    id_tx = (struct bt_stream){0};
    id_rx = (struct bt_stream){0};
    bt_ack_end = 0;
    id_known = false;
    if (!report && !id_link)
        return;
    bt_split_seen = 0;
    if (!++id_link || id_link > 65535)
        id_link = 1;
    bt_record(BT_LINK, id_link);
}
static void id_boundary(void)
{
    if (atomic_flag_test_and_set(&bt_busy)) {
        atomic_store(&id_gap, true);
        return;
    }
    id_new_link(true);
    atomic_flag_clear(&bt_busy);
}
static void id_compare(const uint8_t *local)
{
    int match = -1, serial = -1;
    unsigned link = 0;
    if (!atomic_flag_test_and_set(&bt_busy)) {
        uint64_t seen = atomic_load(&local_advertised);
        link = id_link;
        if (!atomic_load(&id_gap) && seen && !id_tx.count && !id_tx.msg.count) {
            match = seen == compact_local(local);
            if (id_serial)
                serial = id_serial == compact_local(local);
        }
        id_clear();
        atomic_flag_clear(&bt_busy);
    } else
        atomic_store(&id_gap, true);
    bridge_log("identification bt_match=%d", match);
    bridge_log("identity link=%u bt=%d serial=%d", link, match, serial);
}
/* DeviceTransportIdentifiers may carry other TLVs. Only a single valid
 * Bluetooth identifier matters here. Never retain the other identifiers. */
static bool id_peer_byte(struct id_stream *f, unsigned pos, unsigned size, unsigned byte)
{
    if (!f->left) {
        f->word = (f->word << 8 | byte) & 65535;
        if (++f->part == 2) {
            if (f->word < 4 || f->word > size - pos + 1)
                return false;
            f->length = f->word;
        } else if (f->part == 4) {
            f->part = 0;
            f->tag = f->word;
            f->left = f->length - 4;
            if (!f->tag) {
                if (f->left != 18 || f->tags)
                    return false;
                f->tags = 1;
            }
        }
    } else {
        if (!f->tag && !bt_text_byte(&f->local, 18 - f->left, byte))
            return false;
        f->left--;
    }
    return true;
}
static bool id_byte(struct bt_stream *s, bool tx, unsigned b)
{
    struct id_message *m = &s->msg;
    struct id_stream *f = &m->fields;
    unsigned pos = m->count++;
    if (!pos) {
        m->session = s->header[7];
        m->seq = s->header[5];
    }
    if (pos < 6) {
        m->prefix[pos] = b;
        if (pos < 2 && b != 0x40)
            return false;
        if (pos == 3) {
            m->size = bt_word(m->prefix + 2);
            if (m->size < 6 || m->size > 4096)
                return false;
        }
        if (pos == 5) {
            m->code = bt_word(m->prefix + 4);
            if ((tx && m->code == 0x1d01) || (!tx && m->code == 0x1d00))
                id_clear();
        }
    } else if (tx && m->code == 0x1d01 && !m->malformed) {
        f->count = pos + 1;
        f->size = m->size + 1;
        if (!id_tlv(f, b))
            m->malformed = true;
    } else if (!tx && m->code == 0x4e0e && !m->malformed) {
        if (!id_peer_byte(f, pos, m->size, b))
            m->malformed = true;
    } else if (!tx && m->code == 0x4e0d && m->size == 11) {
        static const uint8_t enabled[] = {0, 5, 0, 0, 1};
        if (b != enabled[pos - 6])
            m->malformed = true;
    }
    if (m->count != m->size)
        return true;
    if (s->used >= 8)
        return false;
    struct id_result *r = &s->pending[s->used++];
    *r = (struct id_result){.code = m->code, .detail = m->size};
    if (tx && m->code == 0x1d01) {
        r->detail = (m->malformed || f->part || f->left || f->nested) ? 256 : f->mask;
        if (r->detail != 256) {
            r->local = f->local;
            r->serial = f->serial_ok ? f->serial : 0;
        }
    } else if (!tx && m->code == 0x4e0e && !m->malformed && f->tags && !f->left && !f->part)
        r->local = f->local;
    else if (!tx && m->code == 0x4e0d && m->size == 11 && !m->malformed)
        r->detail = 1;
    *m = (struct id_message){0};
    return true;
}
static unsigned id_commit(struct bt_stream *s, bool tx, uint64_t remote)
{
    unsigned events = 0;
    for (unsigned i = 0; i < s->used; i++) {
        struct id_result r = s->pending[i];
        if (tx) {
            if (r.code == 0x1d01) {
                atomic_store(&local_advertised, r.local);
                id_serial = r.serial;
                bt_record(BT_TX | r.code, r.detail);
                if (id_link)
                    bt_record(BT_BOUND, !r.local || !r.serial ? 0 : (r.local == r.serial ? 1 : 2));
            } else if (r.code == 0x4301 || r.code == 0x5703) {
                bt_record(BT_TX | r.code, r.detail);
                if (r.code == 0x5703) {
                    bt_seq = s->header[5];
                    bt_channel = s->channel;
                    bt_ack_end = mono_ms() + 3000;
                }
            }
        } else {
            switch (r.code) {
                case 0x1d00:
                    events = BT_RESTART;
                    break;
                case 0x1d02:
                    if (r.detail == 6)
                        events |= BT_ACCEPTED;
                    break;
                case 0x1d03:
                case 0xaa04:
                    events |= BT_REJECTED;
                    break;
                case 0x4e0e:
                    if (remote && remote == r.local)
                        events |= BT_IDENTIFIERS;
                    break;
                case 0x4e0d:
                    if (r.detail == 1)
                        events |= BT_AVAILABLE;
                    break;
                case 0x5702:
                case 0x4300:
                    break;
                default:
                    continue;
            }
            bt_record(r.code, 0);
        }
    }
    return events;
}
static unsigned bt_stream_feed(bool tx, uint8_t channel, const uint8_t *p, size_t n,
                               uint64_t remote)
{
    if (!p || !n)
        return 0;
    if (atomic_flag_test_and_set(&bt_busy)) {
        atomic_store(&id_gap, true);
        atomic_fetch_add(&bt_lost, 1);
        return 0;
    }
    unsigned events = 0;
    if (atomic_exchange(&id_gap, false)) {
        id_new_link(true);
        events = BT_RESTART;
    }
    if (id_known && channel != id_channel) {
        /* An ACK on another RFCOMM channel cannot acknowledge our TX. */
        if (!tx && n == 9 && p[0] == 255 && p[1] == 90 && bt_word(p + 2) == 9 && p[4] == 0x40) {
            if (!(bt_aligned & 1)) {
                bt_aligned |= 1;
                bt_record(0x20002, 0);
            }
            atomic_flag_clear(&bt_busy);
            return 0;
        }
        id_new_link(false);
        events = BT_RESTART;
    }
    id_channel = channel;
    id_known = true;
    struct bt_stream *s = tx ? &id_tx : &id_rx;
    for (size_t i = 0; i < n; i++) {
        unsigned pos = s->count++, b = p[i];
        s->channel = channel;
        s->sum += b;
        if (pos < 9) {
            s->header[pos] = b;
            if ((!pos && b != 255) || (pos == 1 && b != 90))
                goto lost;
            if (pos != 8)
                continue;
            s->size = bt_word(s->header + 2);
            if ((s->sum & 255) || s->size < 9 || s->size == 10 || s->size > 8192)
                goto lost;
            s->sum = 0;
            if (!(bt_aligned & (1u << tx))) {
                bt_aligned |= 1u << tx;
                bt_record(0x20002, tx);
            }
            if (s->header[4] & 0x90) {
                id_clear();
                bt_ack_end = 0;
                events = BT_RESTART;
                s->msg = (struct id_message){0};
                *(tx ? &id_rx : &id_tx) = (struct bt_stream){0};
            }
            if (s->size > 9) {

                if (s->msg.count &&
                    (s->msg.session != s->header[7] || (uint8_t)(s->msg.seq + 1) != s->header[5]))
                    goto lost;
                s->msg.seq = s->header[5];
                continue;
            }
        } else if (s->count < s->size) {
            if (!(s->header[4] & 0x90) && !id_byte(s, tx, b))
                goto lost;
            continue;
        } else if (s->sum & 255)
            goto lost;
        if (bt_ack_end && !tx && channel == bt_channel && (s->header[4] & 0x40) &&
            s->header[6] == bt_seq) {
            if (mono_ms() <= bt_ack_end)
                bt_record(BT_ACK_MATCH, 0);
            bt_ack_end = 0;
        }
        unsigned step = id_commit(s, tx, remote);
        if (step & BT_RESTART)
            events = 0;
        events |= step;
        s->count = s->sum = s->used = 0;
    }
    if (s->count || s->msg.count) {
        if (tx && (!s->msg.code || s->msg.code == 0x1d01))
            id_clear();
        bt_split(tx);
    }
    goto out;
lost:
    if (tx || s->msg.code == 0x1d00)
        id_clear();
    if (!tx && s->msg.code == 0x1d00)
        events = BT_RESTART;
    *s = (struct bt_stream){0};
    if (id_link)
        bt_record(BT_BAD, id_link);
out:
    atomic_flag_clear(&bt_busy);
    return events;
}
static __attribute__((unused)) unsigned bt_frames(bool tx, uint8_t ch, const uint8_t *p, size_t n)
{
    return bt_stream_feed(tx, ch, p, n, 0);
}
