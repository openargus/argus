/* Exercise the same inventory replacement used for interface notifications. */
#include <argus_config.h>
#include <argus.h>
#include <arpa/inet.h>
#undef NDEBUG
#include <assert.h>

static struct ArgusSourceStruct source;
static struct ArgusFlowStruct flow;
static struct ArgusModelerStruct model;

static struct ArgusRecordStruct *
report(int input, unsigned int src, unsigned int dst, int sloc, int dloc)
{
    flow.srcint = input;
    flow.canon.flow.ip_flow.ip_src = src;
    flow.canon.flow.ip_flow.ip_dst = dst;
    struct ArgusRecordStruct *rec = ArgusGenerateListRecord(&model, &flow, ARGUS_STATUS);
    assert(rec && rec->dsrs[ARGUS_LOCAL_INDEX] == &rec->local.hdr);
    assert(rec->local.sloc == sloc && rec->local.dloc == dloc);
    return rec;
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
    flow.canon.flow.hdr.type = ARGUS_FLOW_DSR;
    flow.canon.flow.hdr.subtype = ARGUS_FLOW_CLASSIC5TUPLE;
    flow.canon.flow.hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV4;
    flow.canon.flow.hdr.argus_dsrvl8.len = 5;
    flow.dsrs[ARGUS_FLOW_INDEX] = &flow.canon.flow.hdr;
    flow.dsrindex = 1U << ARGUS_FLOW_INDEX;
    ArgusInitMallocList(sizeof(struct ArgusRecordStruct));

    ArgusRefreshLocalAddresses(&source, &dev);
    /* A live IPv4 address must not suppress this interface's IPv6 fallback. */
    struct ArgusRecordStruct matrix = {0};
    matrix.dsrs[ARGUS_FLOW_INDEX] = &matrix.canon.flow.hdr;
    matrix.canon.flow.hdr.subtype = ARGUS_FLOW_LAYER_3_MATRIX;
    matrix.canon.flow.hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV6;
    assert(inet_pton(AF_INET6, "2001:db8::1", matrix.canon.flow.ipv6_flow.ip_src) == 1);
    assert(inet_pton(AF_INET6, "2001:db8::2", matrix.canon.flow.ipv6_flow.ip_dst) == 1);
    assert(ArgusRecordLocality(&source, 0, 0, &matrix) == 3);
    assert(matrix.local.sloc == 0 && matrix.local.dloc == 1);
    assert(inet_pton(AF_INET6, "2001:db8:0:0:8000::", matrix.canon.flow.ipv6_flow.ip_dst) == 1);
    assert(ArgusRecordLocality(&source, 0, 0, &matrix) == 3 && matrix.local.dloc == 2);
    struct ArgusRecordStruct *first = report(0, 0xc000020a, 0xc000024d, 0, 1);
    ArgusFreeListRecord(report(1, 0xc000020a, 0xcb007101, 2, 0));
    ArgusFreeListRecord(report(0, 0xc6336401, 0xcb007101, 2, 2));
    source.ArgusInterface[1].ArgusLocalityGroup = 0; /* bond/dup members */
    ArgusRefreshLocalAddresses(&source, &dev);
    ArgusFreeListRecord(report(1, 0xc000020a, 0xcb007101, 0, 0));

    /* Address removal enables the fallback without rewriting an earlier report. */
    ArgusRefreshLocalAddresses(&source, NULL);
    ArgusFreeListRecord(report(0, 0xc6336401, 0xc000020a, 0, 2));
    struct ArgusRecordStruct *copy = ArgusCopyRecordStruct(first);
    ArgusFreeListRecord(first);
    assert(copy && copy->dsrs[ARGUS_LOCAL_INDEX] == &copy->local.hdr);
    assert(copy->local.sloc == 0 && copy->local.dloc == 1);
    ArgusFreeListRecord(copy);
    ArgusFreeLocalAddresses(&source.ArgusLocalConfig);
    ArgusFreeLocalAddresses(&source.ArgusLocalAddresses);
    ArgusDeleteMallocList();
#ifdef ARGUS_THREADS
    pthread_mutex_destroy(&source.lock);
#endif
    puts("PASS: independent sources, group union, renumbering and deferred locality copies");
    return 0;
}
