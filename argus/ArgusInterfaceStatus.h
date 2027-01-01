/* Argus interface inventory and host network notifications. SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef ARGUS_INTERFACE_STATUS_H
#define ARGUS_INTERFACE_STATUS_H

#include <pcap.h>
#include "../include/argus_interface_mar.h"

/* Device names and addresses remain valid until argus_freealldevs(). */
struct ArgusInterfaceList {
   pcap_if_t *devices;
   struct if_nameindex *names;
   struct ifaddrs *addresses;
};

int argus_findalldevs(struct ArgusInterfaceList *, char *);
void argus_freealldevs(struct ArgusInterfaceList *);
unsigned int argus_interface_index(const pcap_if_t *);
unsigned int argus_interface_mtu(const pcap_if_t *);

int ArgusOpenInterfaceMonitor(void);
struct ArgusSourceStruct;
int ArgusInterfaceMarEnabled(void);
int ArgusInterfaceMarDue(void);
void ArgusReportInterfaces(struct ArgusSourceStruct *, const pcap_if_t *, int periodic, int resync);
struct ArgusInterfaceEdge {
   struct timeval observed;
   unsigned int index;
   char name[ARGUS_IF_NAME_SIZE];
   int link;
};
struct ArgusInterfaceEvents {
   struct ArgusInterfaceEdge *edges;
   size_t count, capacity;
};
void ArgusSaveInterfaceEdge(void *, unsigned int, const char *, int);
/* A NULL inventory means the scan failed; a successful empty scan means removal. */
void ArgusReportInterfaceBatch(struct ArgusSourceStruct *, const struct ArgusInterfaceEvents *,
                               const struct ArgusInterfaceList *, int periodic, int resync);
/* 1: refresh, 2: resynchronize after notification loss, 0: no change, -1: failure.
 * Deliver ordered carrier edges and removals (-1) before coalescing refreshes. */
int ArgusReadInterfaceChanges(int, void (*)(void *, unsigned int, const char *, int), void *);

#endif
