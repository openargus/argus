/* Exercise the same inventory replacement used for interface notifications. */
#include <argus_config.h>
#include <argus.h>
#include <arpa/inet.h>
#undef NDEBUG
#include <assert.h>

static struct ArgusSourceStruct source;
static struct ArgusFlowStruct flow;
static struct ArgusModelerStruct model;

static void
packet(struct ArgusFlowStruct *flow, int input, int reverse)
{
    source.ArgusThisIndex = model.ArgusThisInterface = input;
    model.ArgusTotalPacket++;
    model.ArgusGlobalTime.tv_sec++;
    model.state = reverse ? ARGUS_DIRECTION : 0;
    ArgusUpdateBasicFlow(&model, flow, ARGUS_STATUS);
    ArgusTallyStats(&model, flow);
}

static struct ArgusRecordStruct *
report(struct ArgusFlowStruct *reported, int sloc, int dloc)
{
    ArgusSendFlowRecord(&model, reported, ARGUS_STATUS);
    struct ArgusRecordStruct *rec = (void *)ArgusPopFrontList(model.ArgusOutputList, ARGUS_NOLOCK);
    assert(rec);
    if (source.ArgusGenerateLocality) {
        assert(rec->dsrs[ARGUS_LOCAL_INDEX] == &rec->local.hdr);
        assert(rec->local.sloc == sloc && rec->local.dloc == dloc);
    } else {
        assert(!rec->dsrs[ARGUS_LOCAL_INDEX] && !(rec->dsrindex & (1U << ARGUS_LOCAL_INDEX)));
    }
    return rec;
}

static void
fragment_reports(pcap_if_t *dev, struct sockaddr_in *ip, struct sockaddr_in *mask)
{
    struct ArgusFlowStruct fragment = {0};
    flow.canon.flow.ip_flow.ip_src = 0xc000020a;
    flow.canon.flow.ip_flow.ip_dst = 0xc000024d;
    fragment.canon.flow = flow.canon.flow;
    /* Fragment and transport keys need not order their endpoints alike. */
    fragment.canon.flow.ip_flow.ip_src = flow.canon.flow.ip_flow.ip_dst;
    fragment.canon.flow.ip_flow.ip_dst = flow.canon.flow.ip_flow.ip_src;
    fragment.canon.flow.hdr.argus_dsrvl8.qual |= ARGUS_FRAGMENT;
    fragment.dsrs[ARGUS_FLOW_INDEX] = &fragment.canon.flow.hdr;
    fragment.dsrindex = 1U << ARGUS_FLOW_INDEX;
    fragment.canon.net.hdr.subtype = ARGUS_NETWORK_SUBTYPE_FRAG;
    fragment.dsrs[ARGUS_FRAG_INDEX] = &fragment.canon.net.hdr;

    ip->sin_addr.s_addr = htonl(0xc000020a);
    mask->sin_addr.s_addr = htonl(0xffffff00);
    ArgusRefreshLocalAddresses(&source, dev);
    packet(&fragment, 0, 0); /* orphan arrives before the offset-zero packet */
    ip->sin_addr.s_addr = htonl(0xc000024d);
    mask->sin_addr.s_addr = htonl(0xffffffff);
    ArgusRefreshLocalAddresses(&source, dev);
    model.ArgusGlobalTime.tv_sec -= 2; /* even if the later arrival has an earlier timestamp */
    packet(&flow, 0, 0);
    fragment.canon.net.net_union.frag.parent = &flow;
    ArgusAddToQueue(&flow.frag, &fragment.qhdr, ARGUS_NOLOCK);
    struct ArgusRecordStruct *rec = report(&flow, 0, 1);
    assert(rec->canon.metric.src.pkts == 2 && !fragment.canon.metric.src.pkts);
    ArgusFreeListRecord(rec);

    packet(&fragment, 0, 0); /* only the child has activity in the next report */
    ArgusRefreshLocalAddresses(&source, NULL);
    rec = report(&flow, 2, 0);
    assert(rec->canon.metric.src.pkts == 1 && !fragment.canon.metric.src.pkts);
    ArgusFreeListRecord(rec);
    ArgusRemoveFromQueue(&flow.frag, &fragment.qhdr, ARGUS_NOLOCK);
}

int
main(void)
{
    struct ArgusDeviceStruct a = {.name = "tap0", .type = ARGUS_LIVE_DEVICE};
    struct ArgusDeviceStruct b = {.name = "tap1", .type = ARGUS_LIVE_DEVICE};
    struct sockaddr_in ip = {.sin_family = AF_INET}, mask = {.sin_family = AF_INET};
    ip.sin_addr.s_addr = htonl(0xc000020a);
    mask.sin_addr.s_addr = htonl(0xffffff00);
    pcap_addr_t assignment = {.addr = (void *)&ip, .netmask = (void *)&mask};
    pcap_if_t dev = {.name = "tap0", .addresses = &assignment};
    char fallback[] = "tap0,198.51.100.1/24";
    char second[] = "tap1,203.0.113.1/24";
    char v6[] = "tap0,2001:db8::1/65";

    ArgusSourceTask = &source;
    ArgusModel = &model;
#ifdef ARGUS_THREADS
    assert(pthread_mutex_init(&source.lock, NULL) == 0);
#endif
    source.ArgusInterfaces = 2;
    source.ArgusInterface[0].ArgusDevice = &a;
    source.ArgusInterface[1].ArgusDevice = &b;
    source.ArgusInterface[1].ArgusLocalityGroup = 1;
    source.ArgusGenerateLocality = 1;
    assert(ArgusParseLocalAddress(&source, fallback) && ArgusParseLocalAddress(&source, second));
    assert(ArgusParseLocalAddress(&source, v6));
    model.ArgusSrc = &source;
    model.ArgusOutputList = ArgusNewList();
    flow.canon.flow.hdr.type = ARGUS_FLOW_DSR;
    flow.canon.flow.hdr.subtype = ARGUS_FLOW_CLASSIC5TUPLE;
    flow.canon.flow.hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV4;
    flow.canon.flow.hdr.argus_dsrvl8.len = 5;
    flow.dsrs[ARGUS_FLOW_INDEX] = &flow.canon.flow.hdr;
    flow.dsrindex = 1U << ARGUS_FLOW_INDEX;
    ArgusInitMallocList(sizeof(struct ArgusRecordStruct));

    ArgusRefreshLocalAddresses(&source, &dev);
    /* A live IPv4 address must not suppress this interface's IPv6 fallback. */
    struct ArgusFlowStruct matrix = {0};
    matrix.dsrs[ARGUS_FLOW_INDEX] = &matrix.canon.flow.hdr;
    matrix.dsrindex = 1U << ARGUS_FLOW_INDEX;
    matrix.canon.flow.hdr.type = ARGUS_FLOW_DSR;
    matrix.canon.flow.hdr.subtype = ARGUS_FLOW_LAYER_3_MATRIX;
    matrix.canon.flow.hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV6;
    matrix.canon.flow.hdr.argus_dsrvl8.len = 9;
    assert(inet_pton(AF_INET6, "2001:db8::1", matrix.canon.flow.ipv6_flow.ip_src) == 1);
    assert(inet_pton(AF_INET6, "2001:db8::2", matrix.canon.flow.ipv6_flow.ip_dst) == 1);
    packet(&matrix, 0, 0);
    ArgusFreeListRecord(report(&matrix, 0, 1));
    assert(inet_pton(AF_INET6, "2001:db8:0:0:8000::", matrix.canon.flow.ipv6_flow.ip_dst) == 1);
    packet(&matrix, 0, 0);
    ArgusFreeListRecord(report(&matrix, 0, 2));
    ArgusClearFlowLocality(&matrix);

    flow.canon.flow.ip_flow.ip_src = 0xc000020a;
    flow.canon.flow.ip_flow.ip_dst = 0xc000024d;
    packet(&flow, 0, 0); /* .10/24: assigned -> on-link */
    ip.sin_addr.s_addr = htonl(0xc000024d);
    mask.sin_addr.s_addr = htonl(0xffffffff);
    ArgusRefreshLocalAddresses(&source, &dev);
    packet(&flow, 0, 1); /* .77/32 now, same report */
    struct ArgusRecordStruct *first = report(&flow, 0, 1);
    assert(first->canon.metric.src.pkts == 1 && first->canon.metric.dst.pkts == 1);
    packet(&flow, 0, 1); /* first packet of the next report, in the opposite direction */
    ArgusRefreshLocalAddresses(&source, NULL);
    flow.canon.flow.hdr.subtype |= ARGUS_REVERSE; /* direction corrected before output */
    ArgusFreeListRecord(report(&flow, 0, 2));
    flow.canon.flow.hdr.subtype &= ~ARGUS_REVERSE;

    ip.sin_addr.s_addr = htonl(0xc000020a);
    mask.sin_addr.s_addr = htonl(0xffffff00);
    ArgusRefreshLocalAddresses(&source, &dev);
    flow.canon.flow.ip_flow.ip_dst = 0xcb007101;
    packet(&flow, 1, 1); /* this interval starts on tap1, despite earlier packets on tap0 */
    ArgusFreeListRecord(report(&flow, 2, 0));
    flow.canon.flow.ip_flow.ip_src = 0xc6336401;
    packet(&flow, 0, 0);
    ArgusFreeListRecord(report(&flow, 2, 2));
    source.ArgusInterface[1].ArgusLocalityGroup = 0; /* bond/dup members */
    ArgusRefreshLocalAddresses(&source, &dev);
    flow.canon.flow.ip_flow.ip_src = 0xc000020a;
    packet(&flow, 1, 0);
    ArgusFreeListRecord(report(&flow, 0, 0));

    /* Address removal enables the fallback without rewriting an earlier report. */
    ArgusRefreshLocalAddresses(&source, NULL);
    flow.canon.flow.ip_flow.ip_src = 0xc6336401;
    flow.canon.flow.ip_flow.ip_dst = 0xc000020a;
    packet(&flow, 0, 0);
    ArgusFreeListRecord(report(&flow, 0, 2));
    struct ArgusRecordStruct *copy = ArgusCopyRecordStruct(first);
    ArgusFreeListRecord(first);
    assert(copy && copy->dsrs[ARGUS_LOCAL_INDEX] == &copy->local.hdr);
    assert(copy->local.sloc == 0 && copy->local.dloc == 1);
    ArgusFreeListRecord(copy);
    fragment_reports(&dev, &ip, &mask);
    source.ArgusGenerateLocality = 0;
    fragment_reports(&dev, &ip, &mask);
    ArgusFreeLocalAddresses(&source.ArgusLocalConfig);
    ArgusReleaseLocalInventory(&source.ArgusLocalInventory);
    ArgusDeleteList(model.ArgusOutputList, ARGUS_OUTPUT_LIST);
    ArgusDeleteMallocList();
#ifdef ARGUSMEMDEBUG
    unsigned int buffers, bytes;
    ArgusGetAllocationStats(&buffers, &bytes);
    assert(buffers == 0 && bytes == 0);
#endif
#ifdef ARGUS_THREADS
    pthread_mutex_destroy(&source.lock);
#endif
    puts("PASS: first-packet locality across renumbering, rollover, direction and deferred copies; fragment accounting with labeling on and off");
    return 0;
}
