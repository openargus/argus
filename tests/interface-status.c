/* Standalone on macOS/Linux; deliberately link without libpcap:
 * cc -Iargus tests/interface-status.c argus/ArgusInterfaceStatus.c -o /tmp/interface-status
 */
#include <assert.h>
#include <fcntl.h>
#include <net/if.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "ArgusInterfaceStatus.h"
#include "../include/argus_interface_mar.h"

#ifdef __APPLE__
#include <sys/kern_event.h>
#include <net/net_kev.h>
#elif defined(__linux__)
#include <linux/rtnetlink.h>
#include <linux/if.h>
#endif

static void
record_edge(void *count, unsigned int index, const char *name, int link)
{
#ifdef __APPLE__
   assert(index == 0 && !strcmp(name, "utun42"));
#else
   assert(index == 42 && name == NULL);
#endif
   const int expected[] = {ARGUS_IF_LINK_DOWN, ARGUS_IF_LINK_UP, -1};
   int *i = count;
   assert(*i < 3 && link == expected[(*i)++]);
}

static void
send_change(int fd, unsigned int family, unsigned int code)
{
#ifdef __APPLE__
   uint32_t buffer[64] = {0};
   struct kern_event_msg *msg = (void *)buffer;
   struct net_event_data *link = (void *)msg->event_data;
   msg->total_size = KEV_MSG_HEADER_SIZE + sizeof(*link);
   msg->vendor_code = KEV_VENDOR_APPLE;
   msg->kev_class = KEV_NETWORK_CLASS;
   msg->kev_subclass = family;
   msg->event_code = code;
   strcpy(link->if_name, "utun");
   link->if_unit = 42;
   assert(send(fd, msg, msg->total_size, 0) == msg->total_size);
#else
   struct { struct nlmsghdr header; struct ifinfomsg link; } msg = {0};
   msg.header.nlmsg_len = sizeof(msg);
   msg.header.nlmsg_type = code;
   msg.link.ifi_family = family;
   msg.link.ifi_index = 42;
   if (code == RTM_NEWLINK && family != AF_UNSPEC)
      msg.link.ifi_flags = IFF_UP | (family == AF_INET6 ? IFF_LOWER_UP : 0);
   assert(send(fd, &msg, sizeof(msg), 0) == sizeof(msg));
#endif
}

int
main(void)
{
   struct ArgusInterfaceList list;
   char error[PCAP_ERRBUF_SIZE];
   int pair[2], count = 0, loopback = 0;
   int monitor = ArgusOpenInterfaceMonitor();
   assert(monitor >= 0);
   assert(argus_findalldevs(&list, error) == 0);
   for (pcap_if_t *d = list.devices; d; d = d->next) {
      assert(argus_interface_index(d) == if_nametoindex(d->name));
      if (d->flags & PCAP_IF_LOOPBACK) loopback++;
      for (pcap_if_t *other = d->next; other; other = other->next)
         assert(strcmp(d->name, other->name));
   }
   assert(loopback > 0);
   argus_freealldevs(&list);
   close(monitor);

   /* Exercise the native message decoder without changing host interfaces. */
   assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
   assert(fcntl(pair[0], F_SETFL, O_NONBLOCK) == 0);
#ifdef __APPLE__
   send_change(pair[1], KEV_INET_SUBCLASS, KEV_INET_NEW_ADDR);
   assert(ArgusReadInterfaceChanges(pair[0], record_edge, &count) == 1);
   send_change(pair[1], KEV_INET6_SUBCLASS, KEV_INET6_ADDR_DELETED);
   assert(ArgusReadInterfaceChanges(pair[0], record_edge, &count) == 1);
   send_change(pair[1], KEV_DL_SUBCLASS, KEV_DL_LINK_OFF);
   send_change(pair[1], KEV_DL_SUBCLASS, KEV_DL_LINK_ON);
   send_change(pair[1], KEV_DL_SUBCLASS, KEV_DL_IF_DETACHING);
   send_change(pair[1], KEV_DL_SUBCLASS, KEV_DL_IF_ATTACHED);
#else
   send_change(pair[1], AF_INET, RTM_NEWADDR);
   assert(ArgusReadInterfaceChanges(pair[0], record_edge, &count) == 1);
   send_change(pair[1], AF_INET6, RTM_DELADDR);
   assert(ArgusReadInterfaceChanges(pair[0], record_edge, &count) == 1);
   send_change(pair[1], AF_INET, RTM_NEWLINK);
   send_change(pair[1], AF_INET6, RTM_NEWLINK);
   send_change(pair[1], AF_UNSPEC, RTM_DELLINK);
   send_change(pair[1], AF_UNSPEC, RTM_NEWLINK);
#endif
   assert(ArgusReadInterfaceChanges(pair[0], record_edge, &count) == 1 && count == 3);
   assert(ArgusReadInterfaceChanges(pair[0], record_edge, &count) == 0);
   close(pair[0]);
   close(pair[1]);
   puts("interface inventory and notifications passed");
   return 0;
}
