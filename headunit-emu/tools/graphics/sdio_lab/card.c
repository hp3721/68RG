/* Native-mode SDIO laboratory function. No storage, firmware or host I/O.
 * Protocol references: SD Association, SDIO Simplified Specification 3.00,
 * sections 3-6 and 16. Linux v4.9 drivers/mmc/core/sdio{,_ops,_cis}.c.
 * This synchronous subset has no SPI, UHS, suspend,
 * asynchronous errors or unbounded block streams. */
#include "card.h"

#include <string.h>

enum { INITIAL, READY, STANDBY, SELECTED, INACTIVE };
enum {
    RCA = 1,
    OCR = 0x00ff8000, /* 2.7 through 3.6 V */
    BLOCK_MAX = 512,
    COMMON_CIS = 0x1000,
    FUNCTION_CIS = 0x1100,
    R5_RANGE = 0x0100,
    R5_FUNCTION = 0x0200,
    R5_ERROR = 0x0800,
    R5_CMD = 0x1000,
    R5_TRN = 0x2000,
    R5_ILLEGAL = 0x4000
};

/* All CIS multibyte fields are little-endian. MANFID is an unassigned
 * laboratory placeholder. No serial number or standard function class. */
static const uint8_t common_cis[] = {
    0x20, 4, 0, 0, 0, 0,
    0x21, 2, 0x0c, 0,
    0x22, 4, 0, 0, BLOCK_MAX >> 8, 0x32, /* 512 bytes, 25 Mbit/s/line */
    0xff
};

static const uint8_t function_cis[] = {
    0x21, 2, 0x0c, 0,
    0x22, 42,
    [6] = 1,                           /* function FUNCE payload */
    [6 + 13] = BLOCK_MAX >> 8,
    [6 + 15] = (OCR >> 8) & 0xff,
    [6 + 16] = (OCR >> 16) & 0xff,
    [6 + 28] = 10,                     /* enable timeout in 10 ms units */
    [6 + 42] = 0x91, 2, 0, 0,          /* no standard interface */
    0xff
};

void lab_sdio_reset(LabSdio *s)
{
    if (s) {
        memset(s, 0, sizeof(*s));
    }
}

void lab_sdio_hsp_reset(LabSdio *s)
{
    lab_sdio_reset(s);
    if (s) {
        s->hsp_primary = true;
    }
}

void lab_sdio_bt_class_reset(LabSdio *s)
{
    lab_sdio_hsp_reset(s);
    if (s) s->bt_class = true;
}

void lab_sdio_bt_uart_reset(LabSdio *s)
{
    lab_sdio_bt_class_reset(s);
    if (s) s->bt_uart = true;
}

/* The host selects three FIFO handles at setup. An interrupt presents one
 * eight-byte event on the 31-slot status ring, then the host reads the
 * indicated reply FIFO separately. The host may acknowledge the cursor
 * before requesting the data. See a14-hydra-chip-init.md and
 * a14-hydra-hsp-events.md for the A14 evidence and assumptions. */
static const uint8_t init_request[] = {3, 0, 0, 2, 0x3f, 0};
static const uint8_t init_response[] = {3, 0, 0x10, 0, 0x40, 0};
static const uint8_t query_request[] =
    {3, 0, 0, 2, 0x17, 0, 0, 0, 0, 0, 0xff, 0x7f, 0, 1};
static const uint8_t empty_response[] = {3, 0, 0x10, 0, 0x18, 0, 0, 0, 0, 0, 0, 0};
/* Provider address 1 is local to this virtual card. Class 0x0100 uses
 * bits 10-14 = 1 and 5-9 = 0. Preserve the entire record for the host.
 * No transport choice or claim about the physical board follows. */
#define BT_DESCRIPTOR 1, 4, 0, 0
static const uint8_t bt_record[] = {BT_DESCRIPTOR};
static const uint8_t bt_start_request[] = {3, 0, 0, 2, 0x19, 0, BT_DESCRIPTOR};
/* Tag 1 is assigned by this virtual peripheral. The tag-only confirmation
 * preserves the driver's primary SDIO selection for provider 1. */
static const uint8_t bt_pending[] = {3, 0, 0x10, 0, 0x1a, 0, 1, 0, BT_DESCRIPTOR};
static const uint8_t bt_confirm[] = {3, 0, 0x10, 0, 0x23, 0, 1, 0};
/* A14 consumes 26 bytes for an explicit transport descriptor. UART setup
 * uses only the two-byte type word. The unused tail is zero-filled. */
static const uint8_t uart_confirm[8 + 26] =
    {3, 0, 0x10, 0, 0x23, 0, 1, 0, 2, 0x81, 2, 0};
static const uint8_t bt_stop_request[] = {3, 0, 0, 2, 0x29, 0, 1, 0, 0, 0, 0, 0};
static const uint8_t bt_stopped[] = {3, 0, 0x10, 0, 0x2e, 0, 1, 0};

static const uint8_t *host_message(const LabHsp *h, size_t *length)
{
    switch (h->phase) {
    case LAB_IDLE:
        *length = sizeof init_request;
        return init_request;
    case LAB_CHIP_INIT:
        *length = sizeof query_request;
        return query_request;
    /* The stock SDIO transport consumes host-ready locally to change the
     * bus clock. There is no third command on the wire for an idle card. */
    case LAB_SERVICE_QUERY:
        *length = sizeof bt_start_request;
        return bt_start_request;
    case LAB_BT_OPEN:
        *length = sizeof bt_stop_request;
        return bt_stop_request;
    default:
        *length = 0;
        return NULL;
    }
}

static bool hsp_pending(const LabSdio *s)
{
    /* A WAKING write requests a dedicated interrupt. AWAKE acknowledges
     * it, independently of the status FIFO. F0 INT_PENDING also works
     * with the interrupt outputs masked for polling. */
    return s->wake == 0x13 || s->hsp.status_pending;
}

bool lab_sdio_irq_pending(const LabSdio *s)
{
    return s && s->hsp_primary && s->state == SELECTED && (s->enable & 2) &&
           (s->interrupt_enable & 3) == 3 && hsp_pending(s);
}

static uint8_t hsp_read(const LabHsp *h, uint32_t pos)
{
    if (h->transfer_start == (LAB_STATUS | 0x8000)) {
        if (pos == 0) return h->producer;
        if (pos == 2) return h->consumer;
        if (h->queued && h->producer != h->consumer) {
            unsigned offset = 8 + 8 * h->consumer;
            if (pos == offset) return 0x10;  /* to-host control, curator */
            if (pos == offset + 1) return LAB_REPLY;
            if (pos == offset + 2) return h->length;
        }
    } else if (h->transfer_start == LAB_REPLY && h->queued && pos < h->length) {
        if (h->phase == LAB_CHIP_INIT && pos < sizeof init_response)
            return init_response[pos];
        if (h->phase == LAB_SERVICE_QUERY) {
            if (pos < sizeof empty_response) return empty_response[pos];
            pos -= sizeof empty_response;
            if (pos < sizeof bt_record) return bt_record[pos];
        }
        if (h->phase == LAB_BT_REQUEST && pos < sizeof bt_pending)
            return bt_pending[pos];
        if (h->phase == LAB_BT_CONFIRM && h->length == sizeof uart_confirm &&
            pos < sizeof uart_confirm) return uart_confirm[pos];
        if (h->phase == LAB_BT_CONFIRM && pos < sizeof bt_confirm)
            return bt_confirm[pos];
        if (h->phase == LAB_BT_STOP && pos < sizeof bt_stopped)
            return bt_stopped[pos];
    }
    return 0;
}

static void hsp_write(LabHsp *h, uint32_t pos, uint8_t value)
{
    if (h->transfer_start == LAB_COMMAND) {
        size_t expected;
        const uint8_t *message = host_message(h, &expected);
        if (!message || pos >= expected || message[pos] != value)
            h->command_matches = false;
    } else if (h->transfer_start == LAB_CONTROL && pos < sizeof h->control) {
        h->control[pos] = value;
    }
}

static void post_event(LabHsp *h, uint8_t phase, uint8_t length)
{
    h->phase = phase;
    h->length = length;
    h->queued = 1;
    h->producer = (h->producer + 1) % 31;
    h->status_pending = true;
}

static void next_response(LabSdio *s)
{
    LabHsp *h = &s->hsp;
    /* One reply FIFO. Never replace the previous message until the host
     * has read it and acknowledged its event, in either order. */
    if (h->queued || h->producer != h->consumer) return;
    if (h->phase == LAB_BT_REQUEST) {
        post_event(h, LAB_BT_CONFIRM,
                   s->bt_uart ? sizeof uart_confirm : sizeof bt_confirm);
    } else if (h->phase == LAB_BT_CONFIRM) {
        h->phase = LAB_BT_OPEN;
    } else if (h->phase == LAB_BT_STOP) {
        h->phase = LAB_SERVICE_QUERY;
    }
}

static void hsp_finish(LabSdio *s, bool writing)
{
    LabHsp *h = &s->hsp;
    if (!writing) {
        if (h->transfer_start == (LAB_STATUS | 0x8000) && h->transfer_pos == 256)
            h->status_pending = false;
        if (h->transfer_start == LAB_REPLY && h->transfer_pos >= h->length) {
            h->queued = 0;
            next_response(s);
        }
        return;
    }
    if (h->transfer_start == LAB_CONTROL && h->transfer_pos == 4 &&
        h->control[0] == 0 && h->control[2] == h->producer && !h->control[3]) {
        h->consumer = h->producer;
        next_response(s);
    }
    if (h->transfer_start != LAB_COMMAND || !h->command_matches || h->queued)
        return;
    size_t expected;
    if (!host_message(h, &expected) || h->transfer_pos != expected) return;
    if (h->producer != h->consumer) return;
    switch (h->phase) {
    case LAB_IDLE:
        post_event(h, LAB_CHIP_INIT, sizeof init_response);
        break;
    case LAB_CHIP_INIT:
        post_event(h, LAB_SERVICE_QUERY,
                   sizeof empty_response + (s->bt_class ? sizeof bt_record : 0));
        break;
    case LAB_SERVICE_QUERY:
        if (s->bt_class) post_event(h, LAB_BT_REQUEST, sizeof bt_pending);
        break;
    case LAB_BT_OPEN:
        post_event(h, LAB_BT_STOP, sizeof bt_stopped);
        break;
    }
}

static uint8_t load_byte(const LabSdio *s, unsigned fn, uint32_t addr)
{
    if (s->hsp_primary) {
        if (fn) {
            /* The virtual peripheral assigns its own three FIFO handles.
             * A14 reads them at initial setup. No service data is ready. */
            switch (addr) {
            case 0x21: return LAB_COMMAND;
            case 0x22: return LAB_STATUS;
            case 0x23: return LAB_CONTROL;
            case 0x27: return 1;
            default: return 0;
            }
        }
        /* One F1 entry from the A14 SDIO driver's supported card table.
         * This is a bus model choice, not a physical chip identification. */
        switch (addr) {
        case 0x05: return hsp_pending(s) ? 2 : 0;
        case COMMON_CIS + 2: return 0x2a;
        case COMMON_CIS + 3: return 0x03;
        case COMMON_CIS + 4: return 0x19;
        case 0xf0: return s->wake;
        }
    }
    if (fn) {
        return s->scratch[addr];
    }
    if (addr >= COMMON_CIS) {
        if (addr - COMMON_CIS < sizeof(common_cis)) {
            return common_cis[addr - COMMON_CIS];
        }
        if (addr >= FUNCTION_CIS && addr - FUNCTION_CIS < sizeof(function_cis)) {
            return function_cis[addr - FUNCTION_CIS];
        }
        return 0xff; /* end of tuple chain */
    }
    switch (addr) {
    case 0x00: return 0x32; /* SDIO 2.00, CCCR/FBR format code 2 */
    case 0x01: return 0x02; /* physical layer 2.00, default speed only */
    case 0x02:
    case 0x03: return s->enable; /* IOEx, IORx synchronous readiness */
    case 0x04: return s->interrupt_enable;
    case 0x07: return s->bus;
    case 0x08: return 0x03; /* direct command during data + multiple blocks */
    case 0x0a: return COMMON_CIS >> 8;
    case 0x10a: return FUNCTION_CIS >> 8;
    case 0x10:
    case 0x110: return (uint8_t)s->block_size[addr >> 8];
    case 0x11:
    case 0x111: return (uint8_t)(s->block_size[addr >> 8] >> 8);
    default: return 0; /* includes FBR interface class 0 and interrupt pending */
    }
}

static void store_byte(LabSdio *s, unsigned fn, uint32_t addr, uint8_t value)
{
    if (s->hsp_primary) {
        if (fn) {
            /* Accept host writes, never echo command bytes as a reply. */
            return;
        }
        if (addr == 0xf0) {
            s->wake = value;
            return;
        }
    }
    if (fn) {
        s->scratch[addr] = value;
        return;
    }
    switch (addr) {
    case 0x02:
        if (s->enable && !(value & 2)) {
            if (s->function == 1) {
                s->remaining = 0;
            }
            memset(s->scratch, 0, sizeof(s->scratch));
            memset(&s->hsp, 0, sizeof s->hsp);
            s->wake = 0;
        }
        s->enable = value & 2;
        break;
    case 0x04:
        s->interrupt_enable = value & 3;
        break;
    case 0x07:
        s->bus = value & 0x82; /* DAT3 pull-up disconnect and 1/4-bit mode */
        break;
    case 0x10:
    case 0x11:
    case 0x110:
    case 0x111: {
        uint16_t *size = &s->block_size[addr >> 8];
        unsigned shift = (addr & 1u) * 8u;
        *size = (uint16_t)((*size & ~(0xffu << shift)) | ((unsigned)value << shift));
        break;
    }
    default:
        break; /* read-only and reserved fields */
    }
}

static uint32_t direct(LabSdio *s, unsigned fn, uint32_t addr, uint32_t arg)
{
    bool write = (arg >> 31) != 0;
    uint8_t value = (uint8_t)arg;
    uint32_t state = s->state == SELECTED ? (s->remaining ? R5_TRN : R5_CMD) : 0;
    if (write && !fn && addr == 6) {
        /* CCCR abort/reset is CMD52 only. RES preserves CD Disable. */
        if (value & 8) {
            uint8_t cd_disable = s->bus & 0x80;
            if (s->bt_uart) {
                lab_sdio_bt_uart_reset(s);
            } else if (s->bt_class) {
                lab_sdio_bt_class_reset(s);
            } else if (s->hsp_primary) {
                lab_sdio_hsp_reset(s);
            } else {
                lab_sdio_reset(s);
            }
            s->bus = cd_disable;
        } else if ((value & 7) == s->function) {
            s->remaining = 0;
        }
    } else if (write) {
        store_byte(s, fn, addr, value);
    }
    if (!write || (arg & (1u << 27))) {
        value = load_byte(s, fn, addr);
    }
    return state | value;
}

static uint32_t extended(LabSdio *s, unsigned fn, uint32_t addr, uint32_t arg)
{
    bool write = (arg >> 31) != 0;
    bool block = (arg & (1u << 27)) != 0;
    bool increment = (arg & (1u << 26)) != 0;
    uint32_t count = arg & 511u;
    uint32_t limit = fn ? (s->hsp_primary ? 0x20000u : sizeof(s->scratch)) : 0x18000u;

    if (block) {
        /* Zero blocks means an open-ended stream, never 512 blocks. */
        if (!count || !s->block_size[fn] || s->block_size[fn] > BLOCK_MAX) {
            return R5_CMD | R5_RANGE;
        }
        count *= s->block_size[fn];
    } else if (!count) {
        count = 512;
    }
    if (increment && count > limit - addr) {
        return R5_CMD | R5_RANGE;
    }
    if (!fn && write) {
        uint32_t end = increment ? addr + count - 1 : addr;
        /* SDIO 6.9, 6.13. Block transfers cannot program block sizes. */
        if ((addr <= 6 && end >= 6) ||
            (block && ((addr <= 0x11 && end >= 0x10) || (addr <= 0x111 && end >= 0x110)))) {
            return R5_CMD | R5_ERROR;
        }
    }
    s->function = (uint8_t)fn;
    s->writing = write;
    s->increment = increment;
    s->address = addr;
    s->remaining = count;
    if (s->hsp_primary && fn) {
        s->hsp.transfer_start = addr;
        s->hsp.transfer_pos = 0;
        s->hsp.command_matches = true;
    }
    return R5_TRN;
}

static uint32_t io_command(LabSdio *s, uint8_t cmd, uint32_t arg)
{
    unsigned fn = (arg >> 28) & 7u;
    uint32_t addr = (arg >> 9) & 0x1ffffu;
    uint32_t state = s->remaining ? R5_TRN : R5_CMD;
    if (cmd == 53 && s->remaining) {
        return state | R5_ILLEGAL | R5_ERROR;
    }
    if (fn > 1) {
        return state | R5_FUNCTION;
    }
    if (fn && !s->enable) {
        return state | R5_ERROR;
    }
    if (addr >= (fn ? (s->hsp_primary ? 0x20000u : sizeof(s->scratch)) : 0x18000u)) {
        return state | R5_RANGE;
    }
    return cmd == 52 ? direct(s, fn, addr, arg) : extended(s, fn, addr, arg);
}

size_t lab_sdio_command(LabSdio *s, uint8_t cmd, uint32_t arg, uint8_t *reply, size_t cap)
{
    uint32_t value;
    if (!s || !reply || cap < 4 || s->state == INACTIVE) {
        return 0;
    }
    switch (cmd) {
    case 0:
        return 0; /* SDIO-only card in native mode, no memory to reset */
    case 5:
        if (s->state != INITIAL && s->state != READY) {
            return 0;
        }
        if (arg & 0xffffffu) {
            s->state = (arg & OCR) ? READY : INACTIVE;
        }
        value = (1u << 28) | OCR; /* R4, one function without memory or 1.8 V */
        if (s->state == READY) {
            value |= 1u << 31;
        }
        break;
    case 3:
        if (s->state != READY && s->state != STANDBY) {
            return 0;
        }
        s->state = STANDBY;
        value = RCA << 16; /* SDIO-only R6 has no memory-card state bits */
        break;
    case 7:
        if ((s->state != STANDBY && s->state != SELECTED) || s->remaining) {
            return 0;
        }
        if ((arg >> 16) != RCA) {
            s->state = STANDBY;
            return 0;
        }
        value = ((s->state == STANDBY ? 3u : 4u) << 9) | (1u << 8); /* R1 */
        s->state = SELECTED;
        break;
    case 52:
    case 53:
        /* A host may probe/reset the CCCR abort register before CMD5. */
        if (s->state != SELECTED &&
            !(cmd == 52 && !(arg & 0x70000000u) && ((arg >> 9) & 0x1ffffu) == 6)) {
            return 0;
        }
        value = io_command(s, cmd, arg);
        break;
    default:
        return 0;
    }
    for (unsigned i = 0; i < 4; ++i) {
        reply[i] = (uint8_t)(value >> (24u - 8u * i));
    }
    return 4;
}

bool lab_sdio_read_ready(const LabSdio *s)
{
    return s && s->remaining && !s->writing;
}

bool lab_sdio_write_ready(const LabSdio *s)
{
    return s && s->remaining && s->writing;
}

static size_t transfer(LabSdio *s, uint8_t *dst, const uint8_t *src, size_t len)
{
    if (len > s->remaining) {
        len = s->remaining;
    }
    for (size_t i = 0; i < len; ++i) {
        if (s->hsp_primary && s->function) {
            uint32_t pos = s->hsp.transfer_pos++;
            if (src) hsp_write(&s->hsp, pos, src[i]);
            else dst[i] = hsp_read(&s->hsp, pos);
        } else if (src) {
            store_byte(s, s->function, s->address, src[i]);
        } else {
            dst[i] = load_byte(s, s->function, s->address);
        }
        s->address += s->increment;
    }
    s->remaining -= (uint32_t)len;
    if (len && !s->remaining && s->hsp_primary && s->function)
        hsp_finish(s, s->writing);
    return len;
}

size_t lab_sdio_read(LabSdio *s, void *dst, size_t len)
{
    return dst && lab_sdio_read_ready(s) ? transfer(s, dst, NULL, len) : 0;
}

size_t lab_sdio_write(LabSdio *s, const void *src, size_t len)
{
    return src && lab_sdio_write_ready(s) ? transfer(s, NULL, src, len) : 0;
}
