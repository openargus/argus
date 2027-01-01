/* Live interface configuration observations. SPDX-License-Identifier: GPL-3.0-or-later */
#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif
#include <argus.h>
#include <argus_interface_mar.h>
#include <stddef.h>
#include <net/if.h>
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__sun__)
#include <net/if_dl.h>
#elif defined(__linux__)
#include <netpacket/packet.h>
#endif

struct ArgusInterfaceSnapshot {
    struct ArgusInterfaceState state;
    char name[ARGUS_IF_NAME_SIZE];
    struct ArgusInterfaceAddressV1 addresses[];
};

/* All wire parts of one observation occupy a single status-queue position. */
struct ArgusInterfaceMarker {
    struct ArgusQueueHeader qhdr;
    struct ArgusListStruct parts;
};

void
ArgusFinishInterfaceMarker(struct ArgusQueueHeader *entry, struct ArgusListStruct *output)
{
    struct ArgusInterfaceMarker *marker = (void *)entry;
    struct ArgusRecordStruct *part;
    while ((part = (void *)ArgusPopFrontList(&marker->parts, ARGUS_NOLOCK))) {
        if (output) ArgusQueueOutput(output, part);
        else ArgusFreeListRecord(part);
    }
    ArgusFree(marker);
}

_Static_assert(sizeof(struct ArgusRecordHeader) == 4 && sizeof(struct ArgusInterfaceMarV2) == 156 &&
               sizeof(struct ArgusInterfaceAddressV1) == 24, "v5 interface MAR layout");
_Static_assert(ARGUS_IF_MAR_MAX <= sizeof(struct ArgusCanonRecord), "MAR must fit queued and retry records");
_Static_assert(offsetof(struct ArgusInterfaceMarV2, sensor_status) == offsetof(struct ArgusMarStruct, status) &&
               offsetof(struct ArgusInterfaceMarV2, sequence) == offsetof(struct ArgusMarStruct, nextMrSequenceNum) &&
               offsetof(struct ArgusInterfaceMarV2, start_sec) == offsetof(struct ArgusMarStruct, startime) &&
               offsetof(struct ArgusInterfaceMarV2, observed_sec) == offsetof(struct ArgusMarStruct, now) &&
               offsetof(struct ArgusInterfaceMarV2, sensor_id) == offsetof(struct ArgusMarStruct, uuid) &&
               offsetof(struct ArgusInterfaceMarV2, state) == sizeof(struct ArgusMarStruct), "v1 MAR field positions");

int
ArgusInterfaceMarEnabled(void)
{
    const struct timeval *interval = &ArgusOutputTask->ArgusMarInfReportInterval;
    return ArgusOutputTask->ArgusMarInfTransitions || interval->tv_sec || interval->tv_usec;
}

static int
address_compare(const void *a, const void *b)
{
    return memcmp(a, b, sizeof(struct ArgusInterfaceAddressV1));
}

static unsigned int
prefix_length(const unsigned char *mask, size_t length)
{
    unsigned int bits = 0;
    if (!mask) return 255;
    for (size_t i = 0; i < length * 8; i++) {
        if (mask[i / 8] & (0x80 >> (i % 8))) {
            if (bits != i) return 255;
            bits++;
        }
    }
    return bits;
}

static int
interface_address(const pcap_addr_t *p, struct ArgusInterfaceAddressV1 *entry)
{
    if (!p->addr) return 0;
    memset(entry, 0, sizeof(*entry));
    const unsigned char *mask = NULL, *address;
    size_t length;
    switch (p->addr->sa_family) {
    case AF_INET: {
        entry->family = 4;
        address = (const void *)&((struct sockaddr_in *)p->addr)->sin_addr;
        if (p->netmask) mask = (const void *)&((struct sockaddr_in *)p->netmask)->sin_addr;
        length = 4;
        break;
    }
    case AF_INET6: {
        const struct sockaddr_in6 *ip = (const void *)p->addr;
        entry->family = 6;
        entry->scope = htonl(ip->sin6_scope_id);
        address = ip->sin6_addr.s6_addr;
        if (p->netmask) mask = ((struct sockaddr_in6 *)p->netmask)->sin6_addr.s6_addr;
        length = 16;
        break;
    }
#if defined(AF_LINK)
    case AF_LINK: {
        struct sockaddr_dl *dl = (void *)p->addr;
        address = (const void *)LLADDR(dl);
        length = dl->sdl_alen;
        entry->family = 1;
        break;
    }
#elif defined(__linux__)
    case AF_PACKET: {
        struct sockaddr_ll *ll = (void *)p->addr;
        address = ll->sll_addr;
        length = ll->sll_halen;
        if (length > sizeof(ll->sll_addr)) return 0;
        entry->family = 1;
        break;
    }
#endif
    default: return 0;
    }
    if (!length || length > sizeof(entry->bytes)) return 0;
    memcpy(entry->bytes, address, length);
#if defined(AF_LINK)
    if (entry->family == 6 && IN6_IS_ADDR_LINKLOCAL(&((struct sockaddr_in6 *)p->addr)->sin6_addr)) {
        if (!entry->scope) entry->scope = htonl(entry->bytes[2] * 256u + entry->bytes[3]);
        entry->bytes[2] = entry->bytes[3] = 0;
    }
#endif
    entry->length = length;
    entry->prefix = prefix_length(mask, length);
    return 1;
}

static int
emit_snapshot(struct ArgusSourceStruct *src, struct ArgusDeviceStruct *dev,
              const struct ArgusInterfaceSnapshot *snapshot, unsigned int reason, const struct timeval *observed)
{
    static uint32_t sequence;
    const struct timeval run = ArgusOutputTask->ArgusStartTime;
    struct timeval now;
    if (observed) now = *observed;
    else gettimeofday(&now, NULL);
    struct ArgusInterfaceMarker *marker = ArgusCalloc(1, sizeof(*marker));
    if (!marker) ArgusLog(LOG_ERR, "%s: out of memory", __func__);
    uint32_t seq = ++sequence;
    unsigned int total = ntohl(snapshot->state.address_total), offset = 0;
    const struct ArgusTransportStruct *transport = dev->trans.hdr.type ? &dev->trans : &src->trans;
    do {
        unsigned int count = total - offset;
        if (count > ARGUS_IF_MAR_ADDRESSES) count = ARGUS_IF_MAR_ADDRESSES;
        struct ArgusRecordStruct *queued = ArgusMallocListRecord(sizeof(*queued));
        if (!queued) {
            ArgusFinishInterfaceMarker(&marker->qhdr, NULL);
            ArgusLog(LOG_WARNING, "interface MAR %u for %s: output pool exhausted", seq, dev->name);
            return 0;
        }
        memset(queued, 0, sizeof(*queued));
        struct ArgusRecord *rec = (void *)&queued->canon;
        struct ArgusInterfaceMarV2 *body = (void *)(&rec->hdr + 1);
        size_t bytes = count * sizeof(*snapshot->addresses);
        rec->hdr.type = ARGUS_MAR | ARGUS_VERSION;
        rec->hdr.cause = ARGUS_MAR_INTERFACE;
        rec->hdr.len = (sizeof(rec->hdr) + sizeof(*body) + bytes) / 4;
        queued->hdr = rec->hdr;
        body->sequence = htonl(seq);
        body->cookie = htonl(ARGUS_COOKIE);
        body->major_version = VERSION_MAJOR;
        body->minor_version = VERSION_MINOR;
        body->start_sec = body->observed_sec = htonl(now.tv_sec);
        body->start_usec = body->observed_usec = htonl(now.tv_usec);
        uint32_t status;
        switch (transport->hdr.argus_dsrvl8.qual & ~ARGUS_TYPE_INTERFACE) {
        case ARGUS_TYPE_STRING: status = ARGUS_IDIS_STRING; break;
        case ARGUS_TYPE_IPV4: status = ARGUS_IDIS_IPV4; break;
        case ARGUS_TYPE_IPV6: status = ARGUS_IDIS_IPV6; break;
        case ARGUS_TYPE_UUID: status = ARGUS_IDIS_UUID; break;
        default: status = ARGUS_IDIS_INT; break;
        }
        if (status == ARGUS_IDIS_INT || status == ARGUS_IDIS_IPV4)
            body->sensor_id[0] = htonl(transport->srcid.a_un.value);
        else
            memcpy(body->sensor_id, &transport->srcid.a_un, status == ARGUS_IDIS_STRING ? 4 : 16);
        if (transport->hdr.argus_dsrvl8.qual & ARGUS_TYPE_INTERFACE) status |= ARGUS_ID_INC_INF;
        body->sensor_status = htonl(status);
        body->state = snapshot->state;
        body->state.reason = reason;
        body->state.run_sec = htonl(run.tv_sec);
        body->state.run_usec = htonl(run.tv_usec);
        body->state.address_offset = htonl(offset);
        memcpy(body->name, snapshot->name, sizeof(body->name));
        memcpy(body + 1, snapshot->addresses + offset, bytes);
        ArgusPushBackList(&marker->parts, (void *)queued, ARGUS_NOLOCK);
        offset += count;
    } while (offset < total);
    struct ArgusQueueStruct *queue = src->ArgusModel ? src->ArgusModel->ArgusStatusQueue : NULL;
    if (queue) {
        marker->qhdr.status = ARGUS_QUEUE_INTERFACE_MAR;
        marker->qhdr.qtime = now;
#ifdef ARGUS_NANOSECONDS
        marker->qhdr.qtime.tv_usec *= 1000;
#endif
        ArgusPushQueue(queue, &marker->qhdr, ARGUS_LOCK);
    } else {
        /* An interface without a capture model has no FARs to order against. */
        ArgusFinishInterfaceMarker(&marker->qhdr, ArgusOutputTask->ArgusInputList);
    }
    return 1;
}

static void
remove_interface(struct ArgusSourceStruct *src, struct ArgusDeviceStruct *dev, const struct timeval *observed)
{
    struct ArgusInterfaceSnapshot *s = dev->published;
    if (!s || !(s->state.flags & ARGUS_IF_PRESENT)) return;
    struct ArgusInterfaceSnapshot removed = {.state = s->state};
    memcpy(removed.name, s->name, sizeof(removed.name));
    removed.state.flags = removed.state.link = 0;
    removed.state.mtu = removed.state.address_total = 0;
    if (emit_snapshot(src, dev, &removed, ARGUS_IF_REMOVE, observed)) s->state = removed.state;
}

static void
populate_snapshot(struct ArgusInterfaceSnapshot *s, const pcap_if_t *d, const struct ArgusDeviceStruct *dev)
{
    s->state.ifindex = htonl(argus_interface_index(d));
    s->state.flags = ARGUS_IF_PRESENT;
    if (d->flags & PCAP_IF_LOOPBACK) s->state.flags |= ARGUS_IF_LOOPBACK;
#ifdef PCAP_IF_UP
    s->state.flags |= ARGUS_IF_ADMIN_KNOWN;
    if (d->flags & PCAP_IF_UP) s->state.flags |= ARGUS_IF_ADMIN_UP;
    if (d->flags & PCAP_IF_RUNNING) s->state.flags |= ARGUS_IF_RUNNING;
#endif
#ifdef PCAP_IF_CONNECTION_STATUS
    switch (d->flags & PCAP_IF_CONNECTION_STATUS) {
    case PCAP_IF_CONNECTION_STATUS_CONNECTED: s->state.link = ARGUS_IF_LINK_UP; break;
    case PCAP_IF_CONNECTION_STATUS_DISCONNECTED: s->state.link = ARGUS_IF_LINK_DOWN; break;
    }
#endif
    if (__atomic_load_n(&dev->capture_open, __ATOMIC_ACQUIRE)) s->state.flags |= ARGUS_IF_CAPTURE_OPEN;
    s->state.mtu = htonl(argus_interface_mtu(d));
    size_t n = 0;
    for (pcap_addr_t *p = d->addresses; p; p = p->next)
        n += interface_address(p, &s->addresses[n]);
    qsort(s->addresses, n, sizeof(*s->addresses), address_compare);
    size_t unique = 0;
    for (size_t i = 0; i < n; i++) {
        if (!unique || address_compare(&s->addresses[unique - 1], &s->addresses[i]))
            s->addresses[unique++] = s->addresses[i];
    }
    s->state.address_total = htonl(unique);
}

static void
observe_device(struct ArgusSourceStruct *src, struct ArgusDeviceStruct *dev,
               const pcap_if_t *d, unsigned int reason, int periodic, const struct timeval *observed)
{
    struct ArgusInterfaceSnapshot *old = dev->published;
    int transitions = ArgusOutputTask->ArgusMarInfTransitions;
    if (old && !transitions && !periodic) return;
    size_t n = 0;
    for (pcap_addr_t *p = d ? d->addresses : NULL; p; p = p->next) n++;
    struct ArgusInterfaceSnapshot *s = ArgusCalloc(1, sizeof(*s) + n * sizeof(*s->addresses));
    if (!s) ArgusLog(LOG_ERR, "%s: cannot allocate inventory", __func__);
    s->state.version = ARGUS_IF_MAR_VERSION_2;
    if (strlcpy(s->name, dev->name, sizeof(s->name)) >= sizeof(s->name)) {
        ArgusLog(LOG_WARNING, "%s: interface name too long: %s", __func__, dev->name);
        ArgusFree(s);
        return;
    }
    const struct ArgusTransportStruct *transport = dev->trans.hdr.type ? &dev->trans : &src->trans;
    if (transport->hdr.argus_dsrvl8.qual & ARGUS_TYPE_INTERFACE)
        memcpy(s->state.inf, transport->srcid.inf, sizeof(s->state.inf));
    if (d) {
        populate_snapshot(s, d, dev);
        if (reason == ARGUS_IF_LINK_EVENT) s->state.link = ARGUS_IF_LINK_UP;
        if (transitions && old && old->state.ifindex != s->state.ifindex) remove_interface(src, dev, observed);
    } else if (old) s->state.ifindex = old->state.ifindex;
    if (!old) reason = ARGUS_IF_INITIAL;
    else if (transitions && !reason) {
        if (d && !(old->state.flags & ARGUS_IF_PRESENT)) reason = ARGUS_IF_INITIAL;
        else if (!d && (old->state.flags & ARGUS_IF_PRESENT)) reason = ARGUS_IF_REMOVE;
        else if (memcmp(&old->state, &s->state, sizeof(s->state)) || strcmp(old->name, s->name) ||
                 memcmp(old->addresses, s->addresses, ntohl(s->state.address_total) * sizeof(*s->addresses)))
            reason = ARGUS_IF_CHANGE;
    }
    if (periodic && !reason) reason = ARGUS_IF_PERIODIC;
    if (reason && !emit_snapshot(src, dev, s, reason, observed)) {
        ArgusFree(s);
        return;
    }
    /* A transition coinciding with a status deadline does not consume it.
     * INITIAL itself supplies the first complete snapshot. */
    if (old && periodic && reason != ARGUS_IF_PERIODIC)
        emit_snapshot(src, dev, s, ARGUS_IF_PERIODIC, NULL);
    dev->published = s;
    if (old) ArgusFree(old);
}

/* recvmsg batches are bounded by the native decoder. Retain the edges across
 * its inventory read, so an entire batch is published at one model boundary. */
void
ArgusSaveInterfaceEdge(void *context, unsigned int index, const char *name, int link)
{
    struct ArgusInterfaceEvents *events = context;
    if (events->count == events->capacity) {
        size_t capacity = events->capacity ? 2 * events->capacity : 8;
        void *edges = realloc(events->edges, capacity * sizeof(*events->edges));
        if (!edges) ArgusLog(LOG_ERR, "%s: out of memory", __func__);
        events->edges = edges;
        events->capacity = capacity;
    }
    struct ArgusInterfaceEdge *e = &events->edges[events->count++];
    gettimeofday(&e->observed, NULL);
    e->index = index;
    e->link = link;
    strlcpy(e->name, name ? name : "", sizeof(e->name));
}

static void
report_edge(struct ArgusSourceStruct *src, struct ArgusDeviceStruct *d, const struct ArgusInterfaceEdge *e)
{
    struct ArgusInterfaceSnapshot *s = d->published;
    if (e->link < 0) remove_interface(src, d, &e->observed);
    else if ((s->state.flags & ARGUS_IF_PRESENT) && e->link != s->state.link) {
        int previous = s->state.link;
        s->state.link = e->link;
        if (!emit_snapshot(src, d, s, ARGUS_IF_LINK_EVENT, &e->observed)) s->state.link = previous;
    }
}

void
ArgusReportInterfaceBatch(struct ArgusSourceStruct *src, const struct ArgusInterfaceEvents *events,
                          const struct ArgusInterfaceList *inventory, int periodic, int resync)
{
    if (!ArgusInterfaceMarEnabled()) return;
    if (!ArgusOutputTask->ArgusMarInfTransitions) {
        events = NULL;
        resync = 0;
    }
    for (struct ArgusDeviceStruct *group = (void *)src->ArgusDeviceList->start; group; group = (void *)group->nxt) {
        struct ArgusDeviceStruct *d = group->list ? (void *)group->list->start : group;
        for (; d; d = group->list ? (void *)d->nxt : NULL) {
            if (d->type != ARGUS_LIVE_DEVICE || d->mode || !d->name) continue;
            struct ArgusInterfaceSnapshot *s = d->published;
            const struct ArgusInterfaceEdge *last = NULL;
            for (size_t i = 0; events && i < events->count; i++) {
                const struct ArgusInterfaceEdge *e = &events->edges[i];
                if (!s || (e->name[0] ? strcmp(e->name, d->name) : e->index != ntohl(s->state.ifindex))) continue;
                if (last && last->link == e->link) continue;
                if (last) report_edge(src, d, last);
                last = e;
                /* Discovery retires this model on detach. A replacement gets
                 * its own initial snapshot, even if it reused name and index. */
                if (e->link < 0 && src->ArgusManagedInterface) break;
            }
            const pcap_if_t *current = inventory ? inventory->devices : NULL;
            if (last && last->link < 0 && src->ArgusManagedInterface) {
                report_edge(src, d, last);
                if (periodic && inventory) observe_device(src, d, NULL, 0, periodic, NULL);
                continue;
            }
            while (current && strcmp(current->name, d->name)) current = current->next;
            int snapshot_reason = resync ? ARGUS_IF_RESYNC : 0;
            if (last) {
                /* The final up can carry the scan's addresses if it is the
                 * same interface and the scan does not contradict the edge. */
                if (last->link == ARGUS_IF_LINK_UP && current && argus_interface_index(current) == ntohl(s->state.ifindex) &&
#ifdef PCAP_IF_CONNECTION_STATUS
                    (current->flags & PCAP_IF_CONNECTION_STATUS) != PCAP_IF_CONNECTION_STATUS_DISCONNECTED &&
#endif
                    (s->state.flags & ARGUS_IF_PRESENT) && s->state.link != ARGUS_IF_LINK_UP && !resync)
                    snapshot_reason = ARGUS_IF_LINK_EVENT;
                else
                    report_edge(src, d, last);
            }
            if (inventory) observe_device(src, d, current, snapshot_reason, periodic,
                                         snapshot_reason == ARGUS_IF_LINK_EVENT ? &last->observed : NULL);
        }
    }
}

void
ArgusReportInterfaces(struct ArgusSourceStruct *src, const pcap_if_t *devices, int periodic, int resync)
{
    struct ArgusInterfaceList inventory = {.devices = (pcap_if_t *)devices};
    ArgusReportInterfaceBatch(src, NULL, &inventory, periodic, resync);
}
