/* Host interface inventory and notification sockets. SPDX-License-Identifier: GPL-3.0-or-later */
#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "ArgusInterfaceStatus.h"
#include "../include/argus_interface_mar.h"

#if defined(__APPLE__)
#include <sys/sys_domain.h>
#include <sys/kern_event.h>
#include <net/net_kev.h>
#include <net/if_media.h>
#include <sys/sockio.h>
#elif defined(__linux__)
#include <linux/rtnetlink.h>
#include <linux/if.h>
#endif

/* Keep the kernel index alongside the public fields used by device setup. */
struct ArgusHostInterface {
   pcap_if_t device;
   unsigned int index;
   unsigned int mtu;
};

void
argus_freealldevs(struct ArgusInterfaceList *list)
{
#ifdef CYGWIN
   pcap_freealldevs(list->devices);
#else
   while (list->devices) {
      pcap_if_t *device = list->devices;
      list->devices = device->next;
      while (device->addresses) {
         pcap_addr_t *addr = device->addresses;
         device->addresses = addr->next;
         free(addr);
      }
      free(device);
   }
   if (list->names) if_freenameindex(list->names);
   if (list->addresses) freeifaddrs(list->addresses);
#endif
   memset(list, 0, sizeof(*list));
}

unsigned int
argus_interface_index(const pcap_if_t *device)
{
#ifdef CYGWIN
   return 0;
#else
   return ((const struct ArgusHostInterface *)device)->index;
#endif
}

unsigned int
argus_interface_mtu(const pcap_if_t *device)
{
#ifdef CYGWIN
   return 0;
#else
   return ((const struct ArgusHostInterface *)device)->mtu;
#endif
}

int
argus_findalldevs(struct ArgusInterfaceList *list, char *errbuf)
{
   memset(list, 0, sizeof(*list));
#ifdef CYGWIN
   /* Npcap capture identifiers are not POSIX interface names. */
   for (int i = 0; i < 5; i++) {
      if (pcap_findalldevs(&list->devices, errbuf) == 0) return 0;
      if (i < 4) {
         struct timespec pause = {0, 100000000};
         nanosleep(&pause, NULL);
      }
   }
   return -1;
#else
   pcap_if_t **tail = &list->devices;
   int mediafd = -1;
   if (!(list->names = if_nameindex()) || getifaddrs(&list->addresses) < 0)
      goto fail;

   mediafd = socket(AF_INET, SOCK_DGRAM, 0);
   for (struct if_nameindex *n = list->names; n->if_name; n++) {
      struct ArgusHostInterface *entry = calloc(1, sizeof(*entry));
      unsigned int flags = 0;
      if (!entry) goto fail;
      entry->index = n->if_index;
      pcap_if_t *dev = &entry->device;
      *tail = dev;
      tail = &dev->next;
      dev->name = n->if_name;
#ifdef SIOCGIFMTU
      struct ifreq mtu = {0};
      snprintf(mtu.ifr_name, sizeof(mtu.ifr_name), "%s", dev->name);
      if (mediafd >= 0 && ioctl(mediafd, SIOCGIFMTU, &mtu) == 0)
         entry->mtu = mtu.ifr_mtu;
#endif
      pcap_addr_t **addr_tail = &dev->addresses;
      for (struct ifaddrs *a = list->addresses; a; a = a->ifa_next) {
         if (!a->ifa_name) continue;
         if (strcmp(a->ifa_name, dev->name)) {
#if defined(__linux__)
            /* Linux IPv4 address labels may be e.g. eth0:secondary. */
            size_t prefix = strcspn(a->ifa_name, ":");
            if (!a->ifa_name[prefix] || prefix != strlen(dev->name) ||
                strncmp(a->ifa_name, dev->name, prefix)) continue;
#else
            continue;
#endif
         }
         flags |= a->ifa_flags;
         if (!a->ifa_addr) continue;
         pcap_addr_t *addr = calloc(1, sizeof(*addr));
         if (!addr) goto fail;
         addr->addr = a->ifa_addr;
         addr->netmask = a->ifa_netmask;
         if (a->ifa_flags & IFF_BROADCAST) addr->broadaddr = a->ifa_broadaddr;
         if (a->ifa_flags & IFF_POINTOPOINT) addr->dstaddr = a->ifa_dstaddr;
         *addr_tail = addr;
         addr_tail = &addr->next;
      }
      if (flags & IFF_LOOPBACK) dev->flags |= PCAP_IF_LOOPBACK;
#ifdef PCAP_IF_UP
      if (flags & IFF_UP) dev->flags |= PCAP_IF_UP;
      if (flags & IFF_RUNNING) dev->flags |= PCAP_IF_RUNNING;
#endif
#ifdef PCAP_IF_CONNECTION_STATUS
#if defined(__APPLE__)
      struct ifmediareq media = {0};
      strlcpy(media.ifm_name, dev->name, sizeof(media.ifm_name));
      if (mediafd >= 0 && ioctl(mediafd, SIOCGIFMEDIA, &media) == 0 && (media.ifm_status & IFM_AVALID))
         dev->flags |= (media.ifm_status & IFM_ACTIVE) ? PCAP_IF_CONNECTION_STATUS_CONNECTED : PCAP_IF_CONNECTION_STATUS_DISCONNECTED;
#elif defined(__linux__)
      if (flags & IFF_UP)
         dev->flags |= (flags & IFF_LOWER_UP) ? PCAP_IF_CONNECTION_STATUS_CONNECTED : PCAP_IF_CONNECTION_STATUS_DISCONNECTED;
#endif
#endif
   }
   if (mediafd >= 0) close(mediafd);
   return 0;
fail:
   snprintf(errbuf, PCAP_ERRBUF_SIZE, "interface inventory: %s", strerror(errno));
   if (mediafd >= 0) close(mediafd);
   argus_freealldevs(list);
   return -1;
#endif
}

int
ArgusOpenInterfaceMonitor(void)
{
#if defined(__APPLE__) || defined(__linux__)
   int fd;
#if defined(__APPLE__)
   struct kev_request filter = { KEV_VENDOR_APPLE, KEV_NETWORK_CLASS, KEV_ANY_SUBCLASS };
   fd = socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT);
   if (fd < 0) return -1;
   if (ioctl(fd, SIOCSKEVFILT, &filter) < 0) goto fail;
#else
   struct sockaddr_nl addr = { .nl_family = AF_NETLINK,
      .nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR };
   fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
   if (fd < 0) return -1;
   if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) goto fail;
#endif
   if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) goto fail;
   return fd;
fail: {
      int saved = errno;
      close(fd);
      errno = saved;
      return -1;
   }
#else
   errno = EAFNOSUPPORT;
   return -1;
#endif
}

int
ArgusReadInterfaceChanges(int fd, void (*edge)(void *, unsigned int, const char *, int), void *context)
{
#if defined(__APPLE__) || defined(__linux__)
   int changed = 0;
   /* Bound each batch so sustained network events cannot starve shutdown. */
   for (int i = 0; i < 64; i++) {
      uint32_t buffer[8192];
      struct iovec iov = {buffer, sizeof(buffer)};
      struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
#if defined(__linux__)
      struct sockaddr_nl sender = {0};
      msg.msg_name = &sender;
      msg.msg_namelen = sizeof(sender);
#endif
      ssize_t len = recvmsg(fd, &msg, 0);
      if (len < 0) {
         if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
         if (errno == ENOBUFS) return 2;
         return -1;
      }
      if (!len) { errno = EIO; return -1; }
#if defined(__linux__)
      if (sender.nl_pid != 0) continue;
#endif
      if (msg.msg_flags & MSG_TRUNC) return 2;
#if defined(__APPLE__)
      struct kern_event_msg *event = (void *)buffer;
      if ((size_t)len < KEV_MSG_HEADER_SIZE || event->total_size != (size_t)len) return 2;
      if (event->kev_subclass == KEV_INET_SUBCLASS) {
         switch (event->event_code) {
         case KEV_INET_NEW_ADDR: case KEV_INET_CHANGED_ADDR: case KEV_INET_ADDR_DELETED:
         case KEV_INET_SIFDSTADDR: case KEV_INET_SIFBRDADDR: case KEV_INET_SIFNETMASK:
            changed = 1;
         }
      } else if (event->kev_subclass == KEV_INET6_SUBCLASS) {
         switch (event->event_code) {
         case KEV_INET6_NEW_USER_ADDR: case KEV_INET6_CHANGED_ADDR: case KEV_INET6_ADDR_DELETED:
         case KEV_INET6_NEW_LL_ADDR: case KEV_INET6_NEW_RTADV_ADDR:
            changed = 1;
         }
      } else if (event->kev_subclass == KEV_DL_SUBCLASS) {
         switch (event->event_code) {
         case KEV_DL_IF_DETACHING:
         case KEV_DL_LINK_ON: case KEV_DL_LINK_OFF:
            if ((size_t)len >= KEV_MSG_HEADER_SIZE + sizeof(struct net_event_data)) {
               struct net_event_data *d = (void *)event->event_data;
               char name[IFNAMSIZ];
               if (snprintf(name, sizeof(name), "%.*s%u", IFNAMSIZ, d->if_name, d->if_unit) < (int)sizeof(name))
                  edge(context, 0, name, event->event_code == KEV_DL_IF_DETACHING ? -1 :
                       event->event_code == KEV_DL_LINK_ON ? ARGUS_IF_LINK_UP : ARGUS_IF_LINK_DOWN);
            }
            /* fall through */
         case KEV_DL_IF_ATTACHED: case KEV_DL_IF_DETACHED: case KEV_DL_SIFFLAGS:
         case KEV_DL_SIFMTU: case KEV_DL_SIFMEDIA: case KEV_DL_LINK_ADDRESS_CHANGED:
            changed = 1;
         }
      }
#else
      struct nlmsghdr *h;
      int left = (int)len;
      for (h = (void *)buffer; NLMSG_OK(h, left); h = NLMSG_NEXT(h, left)) {
         switch (h->nlmsg_type) {
         case RTM_DELLINK:
            if (h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct ifinfomsg))) {
               struct ifinfomsg *link = NLMSG_DATA(h);
               edge(context, link->ifi_index, NULL, -1);
            }
            changed = 1;
            break;
         case RTM_NEWLINK: {
            if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg))) return 2;
            struct ifinfomsg *link = NLMSG_DATA(h);
            int carrier = link->ifi_flags & IFF_UP ? !!(link->ifi_flags & IFF_LOWER_UP) : -1;
            int bytes = IFLA_PAYLOAD(h);
            for (struct rtattr *a = IFLA_RTA(link); RTA_OK(a, bytes); a = RTA_NEXT(a, bytes)) {
               if (a->rta_type == IFLA_CARRIER && RTA_PAYLOAD(a) == 1)
                  carrier = *(const unsigned char *)RTA_DATA(a) != 0;
            }
            if (carrier >= 0) edge(context, link->ifi_index, NULL, carrier ? ARGUS_IF_LINK_UP : ARGUS_IF_LINK_DOWN);
            changed = 1;
            break;
         }
         case RTM_NEWADDR: case RTM_DELADDR:
            changed = 1;
            break;
         case NLMSG_OVERRUN: case NLMSG_ERROR:
            return 2;
         }
      }
      if (left) return 2;
#endif
   }
   return changed;
#else
   errno = EAFNOSUPPORT;
   return -1;
#endif
}
