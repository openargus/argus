/* Sensor-relative endpoint locality. SPDX-License-Identifier: GPL-3.0-or-later */
#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <argus.h>
#include <argus_ethertype.h>

_Static_assert(sizeof(struct ArgusNetspatialStruct) == 12, "v5 locality DSR is three words");

enum { LOCAL_CAPTURE = 1, LOCAL_IMPORT = 2 };

struct ArgusLocalAddress {
    struct ArgusLocalAddress *next;
    unsigned char address[16], mask[16];
    unsigned int width, group, usage;
    char name[]; /* only configuration entries carry a source name */
};

/* An orphan fragment can predate its transport flow. Keep the assignments
 * it observed until its packets have been attributed to the parent. */
struct ArgusLocalInventory {
    atomic_uint references;
    struct ArgusLocalAddress *addresses;
};

struct ArgusLocalityObservation {
    long long packet; /* arrival order within this model, irrespective of pcap timestamps */
    struct ArgusLocalInventory *fragmentInventory;
    unsigned int group;
    int8_t sloc, dloc; /* in flow-key order */
};

static struct ArgusLocalAddress *
ArgusAddLocalAddress(struct ArgusLocalAddress **head, const char *name)
{
    size_t length = name ? strlen(name) + 1 : 0;
    struct ArgusLocalAddress *a = ArgusCalloc(1, sizeof(*a) + length);
    if (!a)
        ArgusLog(LOG_ERR, "%s: out of memory", __func__);
    if (length)
        memcpy(a->name, name, length);
    a->next = *head;
    *head = a;
    return a;
}

void
ArgusFreeLocalAddresses(struct ArgusLocalAddress **head)
{
    while (*head) {
        struct ArgusLocalAddress *a = *head;
        *head = a->next;
        ArgusFree(a);
    }
}

void
ArgusReleaseLocalInventory(struct ArgusLocalInventory **slot)
{
    struct ArgusLocalInventory *inventory = *slot;
    *slot = NULL;
    if (inventory && atomic_fetch_sub_explicit(&inventory->references, 1, memory_order_acq_rel) == 1) {
        ArgusFreeLocalAddresses(&inventory->addresses);
        ArgusFree(inventory);
    }
}

int
ArgusParseLocalAddress(struct ArgusSourceStruct *src, char *value)
{
    unsigned char address[16];
    char *cidr = strchr(value, ',');
    if (!cidr || cidr == value)
        return 0;
    *cidr++ = '\0';
    char *bits = strchr(cidr, '/');
    if (!bits)
        return 0;
    *bits++ = '\0';
    if (!*bits || bits[strspn(bits, "0123456789")])
        return 0;
    long prefix = strtol(bits, NULL, 10);
    unsigned int width = strchr(cidr, ':') ? 16 : 4;
    if (prefix > width * 8 || inet_pton(width == 4 ? AF_INET : AF_INET6, cidr, address) != 1)
        return 0;

    struct ArgusLocalAddress *a = ArgusAddLocalAddress(&src->ArgusLocalConfig, value);
    a->width = width;
    memcpy(a->address, address, width);
    memset(a->mask, 0xff, prefix / 8);
    if (prefix % 8)
        a->mask[prefix / 8] = (unsigned char)(0xff << (8 - prefix % 8));
    return 1;
}

static const void *
ArgusSockAddress(const struct sockaddr *sa)
{
    if (sa->sa_family == AF_INET)
        return &((const struct sockaddr_in *)sa)->sin_addr;
    return &((const struct sockaddr_in6 *)sa)->sin6_addr;
}

/* Copy address bytes, never pointers into the replaceable host inventory.
 * A fallback applies to one member/family before taking a group's union. */
void
ArgusRefreshLocalAddresses(struct ArgusSourceStruct *src, const pcap_if_t *devices)
{
    struct ArgusLocalInventory *next = ArgusCalloc(1, sizeof(*next));
    if (!next)
        ArgusLog(LOG_ERR, "%s: out of memory", __func__);
    atomic_init(&next->references, 1);
    for (int i = 0; i < src->ArgusInterfaces; i++) {
        const struct ArgusInterfaceStruct *inf = &src->ArgusInterface[i];
        const struct ArgusDeviceStruct *dev = inf->ArgusDevice;
        int has4 = 0, has6 = 0;
        if (!dev || !dev->name)
            continue;
        if (dev->type == ARGUS_LIVE_DEVICE && !dev->mode) {
            const pcap_if_t *d = devices;
            while (d && strcmp(d->name, dev->name))
                d = d->next;
            for (const pcap_addr_t *p = d ? d->addresses : NULL; p; p = p->next) {
                if (!p->addr || (p->addr->sa_family != AF_INET && p->addr->sa_family != AF_INET6))
                    continue;
                struct ArgusLocalAddress *a = ArgusAddLocalAddress(&next->addresses, NULL);
                if (p->addr->sa_family == AF_INET) {
                    a->width = 4;
                    has4 = 1;
                } else {
                    a->width = 16;
                    has6 = 1;
                }
                memcpy(a->address, ArgusSockAddress(p->addr), a->width);
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
                /* BSD may embed the interface zone in link-local address bytes. */
                if (a->width == 16 && IN6_IS_ADDR_LINKLOCAL(&((const struct sockaddr_in6 *)p->addr)->sin6_addr))
                    a->address[2] = a->address[3] = 0;
#endif
                if (p->netmask && p->netmask->sa_family == p->addr->sa_family)
                    memcpy(a->mask, ArgusSockAddress(p->netmask), a->width);
                else
                    memset(a->mask, 0xff, a->width); /* exact match only */
                a->group = inf->ArgusLocalityGroup;
                a->usage = LOCAL_CAPTURE;
            }
        }
        for (const struct ArgusLocalAddress *c = ArgusSourceTask->ArgusLocalConfig; c; c = c->next) {
            if (strcmp(c->name, dev->name))
                continue;
            struct ArgusLocalAddress *a = ArgusAddLocalAddress(&next->addresses, NULL);
            a->width = c->width;
            memcpy(a->address, c->address, c->width);
            memcpy(a->mask, c->mask, c->width);
            a->group = inf->ArgusLocalityGroup;
            a->usage = LOCAL_IMPORT;
            if (!(c->width == 4 ? has4 : has6))
                a->usage |= LOCAL_CAPTURE;
        }
    }
#ifdef ARGUS_THREADS
    pthread_mutex_lock(&src->lock);
#endif
    struct ArgusLocalInventory *old = src->ArgusLocalInventory;
    src->ArgusLocalInventory = next;
#ifdef ARGUS_THREADS
    pthread_mutex_unlock(&src->lock);
#endif
    ArgusReleaseLocalInventory(&old);
}

static int
ArgusEndpointLocality(const struct ArgusLocalAddress *list, unsigned int group, unsigned int usage,
                      const unsigned char *address, unsigned int width)
{
    int score = 2;
    for (const struct ArgusLocalAddress *a = list; a; a = a->next) {
        if (a->group != group || a->width != width || !(a->usage & usage))
            continue;
        if (!memcmp(a->address, address, width))
            return 0;
        unsigned int i;
        for (i = 0; i < width; i++)
            if ((a->address[i] ^ address[i]) & a->mask[i])
                break;
        if (i == width)
            score = 1;
    }
    return score;
}

static int
ArgusScoreLocality(const struct ArgusFlow *flow, const struct ArgusLocalInventory *inventory,
                   unsigned int usage, struct ArgusLocalityObservation *observation)
{
    uint32_t src4, dst4;
    const void *saddr = &src4, *daddr = &dst4;
    unsigned int width = 4;
    if (!flow)
        return 0;
    int subtype = flow->hdr.subtype & 0x3f;
    int family = flow->hdr.argus_dsrvl8.qual & 0x1f;
    if (subtype == ARGUS_FLOW_ARP && family == ARGUS_TYPE_ARP &&
        flow->arp_flow.pro == ETHERTYPE_IP && flow->arp_flow.pln == 4) {
        src4 = htonl(flow->arp_flow.arp_spa);
        dst4 = htonl(flow->arp_flow.arp_tpa);
    } else if (subtype == ARGUS_FLOW_CLASSIC5TUPLE || subtype == ARGUS_FLOW_LAYER_3_MATRIX) {
        if (family == ARGUS_TYPE_IPV4) {
            src4 = htonl(flow->ip_flow.ip_src);
            dst4 = htonl(flow->ip_flow.ip_dst);
        } else if (family == ARGUS_TYPE_IPV6) {
            saddr = flow->ipv6_flow.ip_src;
            daddr = flow->ipv6_flow.ip_dst;
            width = 16;
        } else
            return 0;
    } else
        return 0;

    const struct ArgusLocalAddress *addresses = inventory ? inventory->addresses : NULL;
    observation->sloc = ArgusEndpointLocality(addresses, observation->group, usage, saddr, width);
    observation->dloc = ArgusEndpointLocality(addresses, observation->group, usage, daddr, width);
    return 1;
}

static int
ArgusReadLocality(struct ArgusSourceStruct *src, const struct ArgusFlow *key, unsigned int usage, int fragment,
                  struct ArgusLocalityObservation *observation)
{
    int input = src->ArgusThisIndex;
    observation->group = input >= 0 && input < ARGUS_MAXINTERFACE ?
                         src->ArgusInterface[input].ArgusLocalityGroup : ARGUS_MAXINTERFACE;
#ifdef ARGUS_THREADS
    pthread_mutex_lock(&src->lock);
#endif
    struct ArgusLocalInventory *inventory = src->ArgusLocalInventory;
    int scored = ArgusScoreLocality(key, inventory, usage, observation);
    if (scored && inventory && fragment) {
        atomic_fetch_add_explicit(&inventory->references, 1, memory_order_relaxed);
        observation->fragmentInventory = inventory;
    }
#ifdef ARGUS_THREADS
    pthread_mutex_unlock(&src->lock);
#endif
    return scored;
}

static void
ArgusSaveLocality(struct ArgusFlowStruct *flow, const struct ArgusLocalityObservation *observation)
{
    if (flow->locality)
        ArgusReleaseLocalInventory(&flow->locality->fragmentInventory);
    else {
        flow->locality = ArgusMalloc(sizeof(*observation));
        if (!flow->locality)
            ArgusLog(LOG_ERR, "%s: out of memory", __func__);
    }
    *flow->locality = *observation;
}

void
ArgusObserveLocality(struct ArgusModelerStruct *model, struct ArgusFlowStruct *flow)
{
    struct ArgusLocalityObservation first = {.packet = model->ArgusTotalPacket};
    int fragment = flow->canon.net.hdr.subtype == ARGUS_NETWORK_SUBTYPE_FRAG;
    if (ArgusReadLocality(model->ArgusSrc, (const void *)flow->dsrs[ARGUS_FLOW_INDEX], LOCAL_CAPTURE, fragment, &first))
        ArgusSaveLocality(flow, &first);
}

void
ArgusClearFlowLocality(struct ArgusFlowStruct *flow)
{
    ArgusReleaseLocalInventory(&flow->locality->fragmentInventory);
    ArgusFree(flow->locality);
    flow->locality = NULL;
}

void
ArgusMergeFragmentLocality(struct ArgusFlowStruct *parent, struct ArgusFlowStruct *fragment)
{
    struct ArgusLocalityObservation *first = fragment->locality;
    if (!parent->locality || first->packet < parent->locality->packet) {
        /* Its parent can have a different endpoint order or an IGMP group address. */
        struct ArgusLocalityObservation parentFirst = {.packet = first->packet, .group = first->group};
        if (ArgusScoreLocality((const void *)parent->dsrs[ARGUS_FLOW_INDEX], first->fragmentInventory,
                               LOCAL_CAPTURE, &parentFirst))
            ArgusSaveLocality(parent, &parentFirst);
    }
    if (!fragment->canon.metric.src.pkts && !fragment->canon.metric.dst.pkts)
        ArgusClearFlowLocality(fragment);
}

int
ArgusRecordLocality(struct ArgusSourceStruct *src, const struct ArgusFlowStruct *flow, struct ArgusRecordStruct *rec)
{
    const struct ArgusFlow *key = (const void *)rec->dsrs[ARGUS_FLOW_INDEX];
    const struct ArgusLocalityObservation *first = flow->locality;
    struct ArgusLocalityObservation imported = {0};
    if ((flow->canon.hdr.type & 0xf0) == ARGUS_NETFLOW) {
        /* An exporter supplies completed observations, not the underlying packets. */
        if (!ArgusReadLocality(src, key, LOCAL_IMPORT, 0, &imported))
            return 0;
        first = &imported;
    }
    if (!first)
        return 0;

    struct ArgusNetspatialStruct *local = &rec->local;
    memset(local, 0, sizeof(*local));
    local->hdr.type = ARGUS_LOCAL_DSR;
    local->hdr.argus_dsrvl8.qual = ARGUS_SRC_LOCAL | ARGUS_DST_LOCAL;
    local->hdr.argus_dsrvl8.len = sizeof(*local) / 4;
    /* Protocol processing may correct direction after the first packet. */
    int reverse = key->hdr.subtype & ARGUS_REVERSE;
    local->sloc = reverse ? first->dloc : first->sloc;
    local->dloc = reverse ? first->sloc : first->dloc;
    rec->dsrs[ARGUS_LOCAL_INDEX] = &local->hdr;
    rec->dsrindex |= 1U << ARGUS_LOCAL_INDEX;
    return local->hdr.argus_dsrvl8.len;
}
