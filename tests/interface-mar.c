/* Exercise the real producer, deferred copy and serializer without changing host networking. */
#include "argus_config.h"
#include <argus.h>
#include <argus_interface_mar.h>
#include <assert.h>

extern struct ArgusRecord *ArgusGenerateInitialMar(struct ArgusOutputStruct *);
extern void ArgusParseResourceFile(struct ArgusModelerStruct *, char *, int);

/* Deliver a dated UDP packet through the same raw-IP decoder as libpcap. */
static void
packet(struct ArgusSourceStruct *src, time_t sec, unsigned char host)
{
    _Alignas(4) unsigned char ip[] = {
        0x45,0,0,28, 0,1,0,0, 64,17,0,0, 192,0,2,19, 198,51,100,1,
        0x30,0x39,0,53, 0,8,0,0
    };
    ip[19] = host;
    struct pcap_pkthdr header = {.ts = {.tv_sec = sec}, .len = sizeof(ip), .caplen = sizeof(ip)};
    ArgusIpPacket((void *)src, &header, ip);
}

static void
init_capture(struct ArgusSourceStruct *src, struct ArgusDeviceStruct *device)
{
    struct ArgusModelerStruct *model = src->ArgusModel;
    ArgusDumpTask = ArgusNewDump(src, NULL);
    model->ArgusSrc = src;
    src->ArgusInterfaces = 1;
    src->ArgusInterface[0].ArgusDevice = device;
    src->timeStampType = ARGUS_TYPE_UTC_MICROSECONDS;
    device->trans = src->trans;
    device->capture_open = 1;
    setArgusFarReportInterval(model, "10");
    ArgusInitModeler(model);
}

#ifndef ARGUS_THREADS
/* A busy callback can service every model tick before returning to the
 * capture loop. Expire just the interface deadline without sleeping. */
static void
busy_fixture(struct ArgusSourceStruct *src, struct ArgusDeviceStruct *device)
{
    struct ArgusModelerStruct *model = src->ArgusModel;
    init_capture(src, device);
    setArgusMarInfReportInterval(ArgusOutputTask, "10");
    time_t base = time(NULL) + 1;
    for (int i = 0; i < 3; i++) {
        packet(src, base + i, 1);
        assert(!ArgusUpdateTime(model));
        ArgusOutputTask->ArgusMarInfTime = (struct timeval){0};
        ArgusServiceLiveSource(src);
        ArgusServiceLiveSource(src); /* no second report before the next deadline */
        assert(model->ArgusStatusQueue->count == i + 2); /* one flow plus snapshots */
    }
    ArgusModelerCleanUp(model);
    int reports = 0, flows = 0;
    struct ArgusRecordStruct *rec;
    while ((rec = (void *)ArgusPopFrontList(model->ArgusOutputList, ARGUS_NOLOCK))) {
        if ((rec->hdr.type & 0xf0) == ARGUS_FAR) {
            assert(rec->canon.metric.src.pkts == 3);
            flows++;
        } else {
            const struct ArgusInterfaceMarV2 *body = (const void *)(&rec->canon.hdr + 1);
            assert(rec->hdr.cause == ARGUS_MAR_INTERFACE && body->state.reason == ARGUS_IF_PERIODIC);
            reports++;
        }
        ArgusFreeListRecord(rec);
    }
    assert(reports == 3 && flows == 1);
}
#endif

static void
ordering_fixture(struct ArgusSourceStruct *src, struct ArgusDeviceStruct *device,
                 struct ArgusInterfaceList *list, struct sockaddr_in *ipv4, FILE *file)
{
    struct ArgusModelerStruct *model = src->ArgusModel;
    init_capture(src, device);
    struct ArgusRecord *start = ArgusGenerateInitialMar(ArgusOutputTask);
    assert(fwrite(start, sizeof(*start), 1, file) == 1);
    ArgusFree(start);
    ArgusReportInterfaces(src, list->devices, 0, 0);
    if (src->ArgusGenerateLocality) ArgusRefreshLocalAddresses(src, list->devices);
    time_t base = time(NULL) + 1;
    model->ArgusUpdateTimer.tv_sec = base + 100;
    packet(src, base, 1);
    packet(src, base + 4, 3);

    struct ArgusInterfaceEvents burst = {0};
    ArgusSaveInterfaceEdge(&burst, 0, device->name, ARGUS_IF_LINK_DOWN);
    ArgusSaveInterfaceEdge(&burst, 0, device->name, ARGUS_IF_LINK_UP);
    burst.edges[0].observed = (struct timeval){base + 2, 250000};
    burst.edges[1].observed = (struct timeval){base + 3, 750000};
    inet_pton(AF_INET, "192.0.2.27", &ipv4->sin_addr);
    ArgusReportInterfaceBatch(src, &burst, list, 0, 0);
    if (src->ArgusGenerateLocality) ArgusRefreshLocalAddresses(src, list->devices);
    packet(src, base + 1, 2);  /* buffered before the down marker */
    packet(src, base + 5, 1);  /* same interval, across both edges */
    ArgusQueueManager(model);
    assert(model->ArgusStatusQueue->count == 6 && !model->ArgusOutputList->count);

    /* Before the down marker's deadline only INITIAL and the two earlier
     * flow starts are due. Its timestamp must retain fractional precision. */
    model->ArgusGlobalTime = (struct timeval){base + 12, ARGUS_FRACTION_TIME / 4 - 1};
    ArgusQueueManager(model);
    assert(model->ArgusOutputList->count == 3);
    model->ArgusGlobalTime.tv_usec++;
    ArgusQueueManager(model);
    assert(model->ArgusOutputList->count == 4);
    model->ArgusGlobalTime.tv_sec = base + 15;
    ArgusQueueManager(model);
    assert(!model->ArgusStatusQueue->count && model->ArgusOutputList->count == 6);

    /* An unexpired multipart observation is one entry, even at shutdown. */
    pcap_addr_t addresses[17] = {0};
    struct sockaddr_in ips[17] = {0};
    for (size_t i = 0; i < 17; i++) {
        ips[i].sin_family = AF_INET;
        ips[i].sin_addr.s_addr = htonl(0xc0000201 + i);
        addresses[i].addr = (void *)&ips[i];
        if (i) addresses[i-1].next = &addresses[i];
    }
    list->devices->addresses = addresses;
    burst.edges[0].observed = (struct timeval){base + 16, 0};
    burst.edges[1].observed = (struct timeval){base + 17, 0};
    ArgusReportInterfaceBatch(src, &burst, list, 0, 0);
    free(burst.edges);
    assert(model->ArgusStatusQueue->count == 2); /* down, then one multipart up */
    ArgusModelerCleanUp(model);
    assert(model->ArgusOutputList->count == 9);

    for (int i = 0; i < 9; i++) {
        struct ArgusRecordStruct *rec = (void *)ArgusPopFrontList(model->ArgusOutputList, ARGUS_NOLOCK);
        uint32_t buffer[8192];
        struct ArgusRecord *wire = ArgusGenerateRecord(model, rec, 0, (void *)buffer);
        if (i == 1 || i == 2 || i == 5) {
            assert((wire->hdr.type & 0xf0) == ARGUS_FAR);
            assert(rec->canon.metric.src.pkts == (i == 1 ? 2 : 1));
            assert(rec->canon.time.src.start.tv_sec == base + (i == 1 ? 0 : i == 2 ? 1 : 4));
            if (i == 1) assert(rec->canon.time.src.end.tv_sec == base + 5);
            if (src->ArgusGenerateLocality) {
                assert(rec->dsrs[ARGUS_LOCAL_INDEX] == &rec->local.hdr);
                /* The buffered packet to .2 was observed after the renumbering. */
                assert(rec->local.sloc == (i == 2 ? 1 : 0) && rec->local.dloc == 2);
            } else {
                assert(!rec->dsrs[ARGUS_LOCAL_INDEX]);
            }
        } else {
            assert(wire->hdr.cause == ARGUS_MAR_INTERFACE);
            const struct ArgusInterfaceMarV2 *body = (const void *)(&wire->hdr + 1);
            const struct ArgusInterfaceState *ext = &body->state;
            if (i == 3 || i == 4) {
                assert(ext->reason == ARGUS_IF_LINK_EVENT);
                assert(ext->link == (i == 3 ? ARGUS_IF_LINK_DOWN : ARGUS_IF_LINK_UP));
                assert(ntohl(body->observed_usec) == (i == 3 ? 250000 : 750000));
                const struct ArgusInterfaceAddressV1 *a = (const void *)(body + 1);
                assert(a->bytes[3] == (i == 3 ? 19 : 27));
            }
            if (i == 6) assert(ext->link == ARGUS_IF_LINK_DOWN);
            if (i >= 7) {
                assert(ntohl(body->observed_sec) == base + 17 && ext->link == ARGUS_IF_LINK_UP);
                assert(ntohl(ext->address_total) == 17 && ntohl(ext->address_offset) == (i == 7 ? 0 : 16));
            }
        }
        size_t bytes = wire->hdr.len * 4u;
        ArgusHtoN(wire);
        assert(fwrite(wire, bytes, 1, file) == 1);
        ArgusFreeListRecord(rec);
    }
}

int
main(int argc, char **argv)
{
    assert(argc == 6);
    int periodic = atoi(argv[4]), transitions = atoi(argv[5]);
    FILE *file = fopen(argv[1], "wb");
    assert(file);
    ArgusModel = ArgusNewModeler();
    struct ArgusSourceStruct *src = ArgusSourceTask = ArgusNewSource(ArgusModel);
    ArgusOutputTask = ArgusNewOutput(src, ArgusModel);
    assert(!ArgusInterfaceMarEnabled() && !ArgusInterfaceMarDue());
    ArgusParseResourceFile(ArgusModel, argv[3], 0);
    assert(ArgusInterfaceMarEnabled() == (periodic || transitions));
    int tick = ArgusInterfaceMarDue();
    assert(tick == periodic);
    unsigned int id = 42;
    setArgusID(src, &id, sizeof(id), ARGUS_TYPE_INT);
    src->trans.hdr.argus_dsrvl8.qual |= ARGUS_TYPE_INTERFACE;
    memcpy(src->trans.srcid.inf, "cap0", 4);
    struct ArgusRecord *start = ArgusGenerateInitialMar(ArgusOutputTask);
    assert(fwrite(start, sizeof(*start), 1, file) == 1);
    ArgusFree(start);

    struct ArgusInterfaceList list;
    char error[PCAP_ERRBUF_SIZE];
    assert(argus_findalldevs(&list, error) == 0 && list.devices);
    pcap_if_t *d = list.devices;
    d->name = "test-capture-interface";
    struct ArgusDeviceStruct device = {.name = d->name, .type = ARGUS_LIVE_DEVICE, .capture_open = 1};
    src->ArgusDeviceList = ArgusNewList();
    ArgusPushBackList(src->ArgusDeviceList, (void *)&device, ARGUS_NOLOCK);
    pcap_addr_t *original = d->addresses;
    struct sockaddr_in ipv4 = {.sin_family = AF_INET}, mask = {.sin_family = AF_INET};
    struct sockaddr_in6 ipv6[2] = {{.sin6_family = AF_INET6}, {.sin6_family = AF_INET6}}, mask6 = {.sin6_family = AF_INET6};
    inet_pton(AF_INET, "192.0.2.1", &ipv4.sin_addr);
    inet_pton(AF_INET, "255.255.255.0", &mask.sin_addr);
    inet_pton(AF_INET6, "2001:db8::1", &ipv6[0].sin6_addr);
    inet_pton(AF_INET6, "fe80::2", &ipv6[1].sin6_addr);
    ipv6[1].sin6_scope_id = 9;
    memset(&mask6.sin6_addr, 0xff, 8);
    pcap_addr_t addr[] = {{.addr = (void *)&ipv4, .netmask = (void *)&mask},
                          {.addr = (void *)&ipv6[0], .netmask = (void *)&mask6},
                          {.addr = (void *)&ipv6[1], .netmask = (void *)&mask6}};
    d->addresses = addr;
    addr[0].next = &addr[1]; addr[1].next = &addr[2];
#ifdef PCAP_IF_CONNECTION_STATUS
    d->flags = PCAP_IF_UP | PCAP_IF_RUNNING | PCAP_IF_CONNECTION_STATUS_CONNECTED;
#endif
    ArgusReportInterfaces(src, d, 0, 0);
    struct ArgusInterfaceEvents events = {0};
    /* Host notifications also include links outside the capture set. */
    ArgusSaveInterfaceEdge(&events, 0, "test-capture-interface2", ARGUS_IF_LINK_DOWN);
    ArgusSaveInterfaceEdge(&events, argus_interface_index(d) + 1, NULL, -1);
    ArgusReportInterfaceBatch(src, &events, &list, 0, 0);
    assert(ArgusOutputTask->ArgusInputList->count == (periodic || transitions)); /* INITIAL only */
    events.count = 0;
    ArgusSaveInterfaceEdge(&events, 0, d->name, ARGUS_IF_LINK_DOWN);
    ArgusSaveInterfaceEdge(&events, 0, d->name, ARGUS_IF_LINK_UP);
    ArgusReportInterfaceBatch(src, &events, &list, 0, 0);
    free(events.edges);
    inet_pton(AF_INET, "192.0.2.19", &ipv4.sin_addr);
    ArgusReportInterfaces(src, d, 0, 0);
    addr[0].next = &addr[2];
    ArgusReportInterfaces(src, d, 0, 0);
    ArgusReportInterfaces(src, d, 0, 0);  /* unchanged scan */
    ArgusReportInterfaces(src, d, tick, 0);
    device.capture_open = 0;
    ArgusReportInterfaces(src, d, 0, 1);
    ArgusReportInterfaces(src, NULL, 0, 0);

    const struct { unsigned int reason; int enabled; } reports[] = {
        {ARGUS_IF_INITIAL, periodic || transitions}, {ARGUS_IF_LINK_EVENT, transitions},
        {ARGUS_IF_LINK_EVENT, transitions}, {ARGUS_IF_CHANGE, transitions},
        {ARGUS_IF_CHANGE, transitions}, {ARGUS_IF_PERIODIC, periodic},
        {ARGUS_IF_RESYNC, transitions}, {ARGUS_IF_REMOVE, transitions}
    };
    unsigned int sequence = 0;
    for (size_t i = 0; i < sizeof(reports)/sizeof(*reports); i++) {
        if (!reports[i].enabled) continue;
        struct ArgusRecordStruct *queued = (void *)ArgusPopFrontList(ArgusOutputTask->ArgusInputList, ARGUS_NOLOCK);
        assert(queued);
        struct ArgusRecordStruct *copy = ArgusCopyRecordStruct(queued);
        ArgusFreeListRecord(queued);
        uint32_t buffer[ARGUS_IF_MAR_MAX / 4];
        struct ArgusRecord *wire = ArgusGenerateRecord(ArgusModel, copy, 0, (void *)buffer);
        size_t length = wire->hdr.len * 4u;
        const struct ArgusInterfaceMarV2 *body = (const void *)(&wire->hdr + 1);
        const struct ArgusInterfaceState *ext = &body->state;
        assert(ext->version == 2 && ext->reason == reports[i].reason && ntohl(body->sequence) == ++sequence);
        assert(ntohl(wire->argus_mar.value) == 42 && !strcmp(body->name, device.name));
        assert(!memcmp(ext->inf, "cap0", 4));
        assert(wire->argus_mar.startime.tv_sec == wire->argus_mar.now.tv_sec &&
               wire->argus_mar.startime.tv_usec == wire->argus_mar.now.tv_usec);
        assert(ntohl(ext->address_total) == (i < 4 ? 3 : i < 7 ? 2 : 0));
        const struct ArgusInterfaceAddressV1 *a = (const void *)(body + 1);
        assert(length == 160 + ntohl(ext->address_total) * 24);
        if (i < 7) {
            assert(a->family == 4 && a->prefix == 24 && a->bytes[3] == (i < 3 ? 1 : 19));
            const struct ArgusInterfaceAddressV1 *last = a + ntohl(ext->address_total) - 1;
            assert(last->prefix == 64 && ntohl(last->scope) == 9 && last->bytes[15] == 2);
        }
        if (i == 1 || i == 2) assert(ext->link == (i == 1 ? ARGUS_IF_LINK_DOWN : ARGUS_IF_LINK_UP));
        assert(((ext->flags & ARGUS_IF_CAPTURE_OPEN) != 0) == (i < 6));
        ArgusHtoN(wire);
        assert(fwrite(wire, length, 1, file) == 1);
        ArgusFreeListRecord(copy);
    }
    assert(!ArgusOutputTask->ArgusInputList->count);
    assert(fclose(file) == 0);
#ifndef ARGUS_THREADS
    if (periodic && !transitions)
        busy_fixture(src, &device);
#endif
    if (transitions) {
        file = fopen(argv[2], "wb");
        assert(file);
        ordering_fixture(src, &device, &list, &ipv4, file);
        assert(fclose(file) == 0);
    }
    d->addresses = original;
    if (periodic && transitions) {
        /* The next inventory observes a closed handle on the status deadline. */
        src->ArgusModel = NULL;
        device.capture_open = 0;
        ArgusReportInterfaces(src, d, 1, 0);
        const unsigned int due[] = {ARGUS_IF_CHANGE, ARGUS_IF_PERIODIC};
        for (size_t i = 0; i < sizeof(due)/sizeof(*due); i++) {
            struct ArgusRecordStruct *rec = (void *)ArgusPopFrontList(ArgusOutputTask->ArgusInputList, ARGUS_NOLOCK);
            assert(rec);
            const struct ArgusInterfaceMarV2 *body = (const void *)(&rec->canon.hdr + 1);
            assert(body->state.reason == due[i] && !(body->state.flags & ARGUS_IF_CAPTURE_OPEN));
            ArgusFreeListRecord(rec);
        }
        assert(!ArgusOutputTask->ArgusInputList->count);
    }
    argus_freealldevs(&list);
    return 0;
}
