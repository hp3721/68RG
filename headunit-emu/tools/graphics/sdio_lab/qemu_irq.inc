/* SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Local addition to the QEMU 11.1 SDHCI model. This card generates all
 * transitions synchronously during command/data transfers. SDHCI calls
 * sdhci_update_irq on completion and on enable/mask changes. A future
 * asynchronous peripheral would need an explicit bus callback too.
 */
#include "qemu/rcu.h"
#include "qemu/rcu_queue.h"

static void gr86_lab_update_irq(SDHCIState *s)
{
    RCU_READ_LOCK_GUARD();
    BusChild *child = QTAILQ_FIRST_RCU(&s->sdbus.qbus.children);
    if (!child || !object_dynamic_cast(OBJECT(child->child), "gr86-lab-sdio")) {
        return;
    }
    /* Level-sensitive SDIO IRQ on active-low DAT1. The stock slot
     * calculation still owns signal masking, other IRQs and the PCI pin. */
    if ((s->prnsts & SDHC_CARD_PRESENT) && (s->pwrcon & SDHC_POWER_ON) &&
        (s->norintstsen & SDHC_NISEN_CARDINT) &&
        !(sdbus_get_dat_lines(&s->sdbus) & 2)) {
        s->norintsts |= SDHC_NIS_CARDINT;
    } else {
        s->norintsts &= ~SDHC_NIS_CARDINT;
    }
}
