#ifndef GR86_LAB_SDIO_CARD_H
#define GR86_LAB_SDIO_CARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* A single host serializes commands and data. Reset before first use.
 * The state is self-contained so the controller may embed it by value. */
typedef struct LabHsp {
    uint8_t phase, producer, consumer, queued, length;
    uint8_t control[4];
    bool status_pending, command_matches;
    uint32_t transfer_start, transfer_pos;
} LabHsp;

typedef struct LabSdio {
    uint8_t scratch[4096];
    uint16_t block_size[2];
    uint8_t state, enable, interrupt_enable, bus;
    uint8_t function;
    bool increment, writing;
    bool hsp_primary;
    bool bt_class;
    bool bt_uart;
    uint8_t wake;
    LabHsp hsp;
    uint32_t address, remaining;
} LabSdio;

/* Power reset, including all volatile bytes. */
void lab_sdio_reset(LabSdio *s);
/* Opt-in transport lab only. Empty service enumeration, no actual radio. */
void lab_sdio_hsp_reset(LabSdio *s);
/* Adds a local service and its management queues. No RF or host HCI. */
void lab_sdio_bt_class_reset(LabSdio *s);
/* Select the secondary type-2 transport opened by A14's TTY driver. */
void lab_sdio_bt_uart_reset(LabSdio *s);
enum { LAB_COMMAND = 1, LAB_STATUS = 2, LAB_CONTROL = 3, LAB_REPLY = 4 };
enum {
    LAB_IDLE, LAB_CHIP_INIT, LAB_SERVICE_QUERY,
    LAB_BT_REQUEST, LAB_BT_CONFIRM, LAB_BT_OPEN, LAB_BT_STOP
};
bool lab_sdio_irq_pending(const LabSdio *s);

/* Native SD mode. Argument is host-order. Return four big-endian response
 * bytes without framing or CRC, or zero for no response. A missing/short
 * reply buffer never commits a command. Data buffers must be independent
 * of card state. Short data calls continue at the next transfer position. */
size_t lab_sdio_command(LabSdio *s, uint8_t cmd, uint32_t arg, uint8_t *reply, size_t cap);
bool lab_sdio_read_ready(const LabSdio *s);
bool lab_sdio_write_ready(const LabSdio *s);
size_t lab_sdio_read(LabSdio *s, void *dst, size_t len);
size_t lab_sdio_write(LabSdio *s, const void *src, size_t len);

#endif
