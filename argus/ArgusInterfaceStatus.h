/* Argus interface inventory and host network notifications. SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef ARGUS_INTERFACE_STATUS_H
#define ARGUS_INTERFACE_STATUS_H

#include <pcap.h>

/* Device names and addresses remain valid until argus_freealldevs(). */
struct ArgusInterfaceList {
   pcap_if_t *devices;
   struct if_nameindex *names;
   struct ifaddrs *addresses;
};

int argus_findalldevs(struct ArgusInterfaceList *, char *);
void argus_freealldevs(struct ArgusInterfaceList *);
unsigned int argus_interface_index(const pcap_if_t *);

int ArgusOpenInterfaceMonitor(void);
/* Returns 1 to refresh the inventory, 0 for unrelated events, or -1 on failure.
 * Report deletions separately: a name/index can be reused in the same batch. */
int ArgusReadInterfaceChanges(int, void (*)(void *, unsigned int, const char *), void *);

#endif
