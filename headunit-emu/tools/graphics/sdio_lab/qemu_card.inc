/* SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Compiled at the end of the lab copy of QEMU 11.1 hw/sd/sd.c, where
 * SDState is defined. The regular SD and eMMC models are unchanged.
 */
#include "card.h"

#define TYPE_GR86_LAB_SDIO "gr86-lab-sdio"

typedef struct Gr86LabCard {
    SDState parent_obj;
    LabSdio card;
    uint64_t observed;
    bool read_seen;
    bool write_seen;
    bool hsp_primary;
    bool bt_class;
    bool bt_uart;
    unsigned control_writes;
    unsigned accepted_commands, rejected_commands;
    unsigned read_reports;
    unsigned wake_transitions, client_transfers;
    unsigned setup_mask;
} Gr86LabCard;

DECLARE_INSTANCE_CHECKER(Gr86LabCard, GR86_LAB_SDIO, TYPE_GR86_LAB_SDIO)

static void gr86_lab_sync_dat1(Gr86LabCard *s)
{
    s->parent_obj.dat_lines = lab_sdio_irq_pending(&s->card) ? 0xd : 0xf;
}

static void gr86_lab_reset(DeviceState *dev)
{
    Gr86LabCard *s = GR86_LAB_SDIO(dev);
    if (s->bt_uart) {
        lab_sdio_bt_uart_reset(&s->card);
    } else if (s->bt_class) {
        lab_sdio_bt_class_reset(&s->card);
    } else if (s->hsp_primary) {
        lab_sdio_hsp_reset(&s->card);
    } else {
        lab_sdio_reset(&s->card);
    }
    s->control_writes = s->setup_mask = 0;
    s->accepted_commands = s->rejected_commands = 0;
    s->wake_transitions = s->client_transfers = 0;
    s->read_reports = 0;
    s->parent_obj.dat_lines = 0xf;
    s->parent_obj.cmd_line = true;
    s->observed = 0;
    s->read_seen = false;
    s->write_seen = false;
}

static void gr86_lab_realize(DeviceState *dev, Error **errp)
{
    SDBus *bus = SD_BUS(qdev_get_parent_bus(dev));
    Gr86LabCard *s = GR86_LAB_SDIO(dev);

    if (s->bt_class && !s->hsp_primary) {
        error_setg(errp, "bt-class requires hsp-primary");
        return;
    }
    if (s->bt_uart && !s->bt_class) {
        error_setg(errp, "bt-uart requires bt-class");
        return;
    }

    if (SDMMC_COMMON(dev)->blk) {
        error_setg(errp, "The laboratory SDIO function has no storage");
        return;
    }
    gr86_lab_reset(dev);
    sdbus_set_inserted(bus, true);
    sdbus_set_readonly(bus, false);
}

static void gr86_lab_unrealize(DeviceState *dev)
{
    sdbus_set_inserted(SD_BUS(qdev_get_parent_bus(dev)), false);
}

static bool gr86_lab_present(SDState *sd)
{
    return true;
}

static bool gr86_lab_readonly(SDState *sd)
{
    return false;
}

static size_t gr86_lab_command(SDState *sd, SDRequest *req,
                               uint8_t *resp, size_t cap)
{
    Gr86LabCard *s = GR86_LAB_SDIO(sd);
    uint8_t last_wake = s->card.wake;
    size_t n = lab_sdio_command(&s->card, req->cmd, req->arg, resp, cap);
    gr86_lab_sync_dat1(s);
    if (s->card.wake != last_wake && s->wake_transitions < 12) {
        const char *action = s->card.wake == 0x13 ? "request" :
                             s->card.wake == 0x11 ? "awake" :
                             s->card.wake == 0x10 ? "sleep" : "other";
        s->wake_transitions++;
        fprintf(stderr, "GR86_LAB_HSP wake=%s dat1_low=%d\n",
                action, lab_sdio_irq_pending(&s->card));
    }
    if (s->hsp_primary && n == 4 && req->cmd == 52 &&
        ((req->arg >> 28) & 15) == 1 && !(resp[2] & 0xcb)) {
        unsigned addr = (req->arg >> 9) & 0x1ffff;
        unsigned bit = addr == 0x27 ? 1 : addr == 0x22 ? 2 :
                       addr == 0x23 ? 4 : addr == 0x21 ? 8 : 0;
        if (bit && !(s->setup_mask & bit)) {
            s->setup_mask |= bit;
            fprintf(stderr, "GR86_LAB_HSP setup_mask=%u\n", s->setup_mask);
        }
    }
    if (req->cmd < 64 && !(s->observed & BIT_ULL(req->cmd))) {
        s->observed |= BIT_ULL(req->cmd);
        fprintf(stderr, "GR86_LAB_SDIO cmd=%u response_bytes=%zu\n",
                (unsigned)req->cmd, n);
    }
    return n;
}

static bool gr86_lab_data_ready(SDState *sd)
{
    return lab_sdio_read_ready(&GR86_LAB_SDIO(sd)->card);
}

static bool gr86_lab_receive_ready(SDState *sd)
{
    return lab_sdio_write_ready(&GR86_LAB_SDIO(sd)->card);
}

/* QEMU's sdbus_read_data and sdbus_write_data require progress even
 * when the host clocks beyond the transfer. Idle data lines read high. */
static size_t gr86_lab_read(SDState *sd, void *buf, size_t len)
{
    Gr86LabCard *s = GR86_LAB_SDIO(sd);
    size_t n = lab_sdio_read(&s->card, buf, len);
    gr86_lab_sync_dat1(s);
    if (s->hsp_primary && n && !s->card.remaining && s->card.function == 1 &&
        s->read_reports < 24) {
        const LabHsp *h = &s->card.hsp;
        ++s->read_reports;
        fprintf(stderr, "GR86_LAB_HSP read=%s bytes=%u\n",
                h->transfer_start == (LAB_STATUS | 0x8000) ? "status" :
                h->transfer_start == LAB_REPLY ? "reply" : "other",
                (unsigned)h->transfer_pos);
    }
    if (n && !s->read_seen) {
        fprintf(stderr, "GR86_LAB_SDIO transfer=read\n");
        s->read_seen = true;
    }
    if (n < len) {
        memset((uint8_t *)buf + n, 0xff, len - n);
    }
    return len;
}

static void gr86_lab_report_write(Gr86LabCard *s, unsigned previous_phase)
{
    const LabHsp *h = &s->card.hsp;
    unsigned bytes = h->transfer_pos;

    if (h->transfer_start == LAB_COMMAND) {
        /* The card can reject a matching prefix for length or FIFO state.
         * Keep separate budgets so retries cannot hide an accepted STOP. */
        bool matched = h->phase != previous_phase;
        unsigned *count = matched ? &s->accepted_commands : &s->rejected_commands;
        if (*count >= 8) {
            return;
        }
        ++*count;
        fprintf(stderr, "GR86_LAB_HSP fifo=command write=%u bytes=%u\n",
                s->accepted_commands + s->rejected_commands, bytes);
        if (matched && s->accepted_commands == 1) {
            fprintf(stderr, "GR86_LAB_HSP first_command_complete=1\n");
        }
        fprintf(stderr, "GR86_LAB_HSP phase=%u matched=%d dat1_low=%d\n",
                (unsigned)h->phase, matched, lab_sdio_irq_pending(&s->card));
    } else if (h->transfer_start == LAB_CONTROL) {
        if (s->control_writes < 8) {
            fprintf(stderr, "GR86_LAB_HSP fifo=control write=%u bytes=%u\n",
                    ++s->control_writes, bytes);
        }
    } else if (previous_phase == LAB_BT_OPEN && h->phase == LAB_BT_OPEN &&
               h->transfer_start != LAB_REPLY && h->transfer_start != LAB_STATUS &&
               h->transfer_start != (LAB_STATUS | 0x8000) &&
               s->client_transfers < 12) {
        fprintf(stderr, "GR86_LAB_HSP after_confirm=%u command_fifo=0 bytes=%u\n",
                ++s->client_transfers, bytes);
    }
}

static size_t gr86_lab_write(SDState *sd, const void *buf, size_t len)
{
    Gr86LabCard *s = GR86_LAB_SDIO(sd);
    unsigned previous_phase = s->card.hsp.phase;
    size_t n = lab_sdio_write(&s->card, buf, len);
    gr86_lab_sync_dat1(s);
    /* Only the final data callback commits a CMD53. */
    if (s->hsp_primary && n && !s->card.remaining && s->card.function == 1) {
        gr86_lab_report_write(s, previous_phase);
    }
    if (n && !s->write_seen) {
        fprintf(stderr, "GR86_LAB_SDIO transfer=write\n");
        s->write_seen = true;
    }
    return len;
}

static const VMStateDescription gr86_lab_vmsd = {
    .name = TYPE_GR86_LAB_SDIO,
    .unmigratable = true,
};

static const Property gr86_lab_properties[] = {
    DEFINE_PROP_BOOL("hsp-primary", Gr86LabCard, hsp_primary, false),
    DEFINE_PROP_BOOL("bt-class", Gr86LabCard, bt_class, false),
    DEFINE_PROP_BOOL("bt-uart", Gr86LabCard, bt_uart, false),
};

static void gr86_lab_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    SDCardClass *sc = SDMMC_COMMON_CLASS(klass);

    dc->desc = "GR86 one-function SDIO laboratory device (no storage or radio)";
    dc->realize = gr86_lab_realize;
    dc->unrealize = gr86_lab_unrealize;
    dc->vmsd = &gr86_lab_vmsd;
    device_class_set_props(dc, gr86_lab_properties);
    device_class_set_legacy_reset(dc, gr86_lab_reset);
    sc->get_inserted = gr86_lab_present;
    sc->get_readonly = gr86_lab_readonly;
    sc->do_command = gr86_lab_command;
    sc->read_data = gr86_lab_read;
    sc->write_data = gr86_lab_write;
    sc->data_ready = gr86_lab_data_ready;
    sc->receive_ready = gr86_lab_receive_ready;
}

static const TypeInfo gr86_lab_types[] = {
    {
        .name = TYPE_GR86_LAB_SDIO,
        .parent = TYPE_SDMMC_COMMON,
        .instance_size = sizeof(Gr86LabCard),
        .class_init = gr86_lab_class_init,
    },
};
DEFINE_TYPES(gr86_lab_types)
