/* Check admission and on-wire interval invariants without a timing threshold. */
#include <argus_config.h>
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <argus.h>
#undef NDEBUG
#include <assert.h>

extern void *ArgusCreateIPv4Flow(struct ArgusModelerStruct *, struct ip *);
extern int ArgusUpdateFRAGState(struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char, unsigned short);

int
main(void)
{
   struct ArgusModelerStruct model = {0};
   struct ArgusSystemFlow key = {0};
   struct ArgusFlowStruct child = {0};
   struct ArgusFragObject *frag = &child.canon.net.net_union.frag;
   struct ArgusFragOffsetStruct later = {.start = 32, .end = 40};
   struct ip ip = {.ip_v = 4, .ip_p = IPPROTO_UDP, .ip_id = htons(123)};
   const struct {
      int ihl, total, wire, off, coverage;
   } cases[] = {
      {6, 23, 24, IP_MF, 0},         /* negative payload length */
      {5, 20, 20, 5, 0},             /* empty terminal fragment */
      {5, 36, 32, 2, 0},             /* more bytes claimed than on wire */
      {5, 36, 36, 8190, 0},          /* range beyond maximum IPv4 payload */
      {5, 28, 28, IP_MF | 1, 8},    /* header-only snapshot, valid coverage */
   };

   model.ArgusThisFlow = &key;
   model.ArgusFlowKey = ARGUS_FLOW_KEY_CLASSIC5TUPLE;
   child.canon.net.hdr.subtype = ARGUS_NETWORK_SUBTYPE_FRAG;
   child.dsrs[ARGUS_FRAG_INDEX] = &child.canon.net.hdr;
   frag->offsets.end = 8;
   frag->offsets.nxt = &later;
   frag->bytes = 16;
   for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
      ip.ip_hl = cases[i].ihl;
      ip.ip_len = htons(cases[i].total);
      ip.ip_off = htons(cases[i].off);
      model.ArgusThisUpHdr = (unsigned char *)&ip;
      model.ArgusThisSnapEnd = (unsigned char *)(&ip + 1);
      model.ArgusThisLength = cases[i].wire;
      model.ArgusSnapLength = sizeof(ip);

      assert(ArgusCreateIPv4Flow(&model, &ip) == &key);
      assert(key.hdr.argus_dsrvl8.qual & ARGUS_FRAGMENT);
      assert(key.frag_flow.ip_id == 123 && key.frag_flow.ip_p == IPPROTO_UDP);
      assert(model.ArgusThisLength == cases[i].coverage && model.ArgusSnapLength == 0);
      assert(!ArgusUpdateFRAGState(&model, &child, ARGUS_STATUS, ETHERTYPE_IP));
      assert(frag->fragnum == i + 1 && frag->offsets.nxt == &later && later.nxt == NULL);
      assert(frag->totlen == 0 && frag->offsets.start == 0 && !child.frag_capture);
      assert(frag->bytes == 16 + cases[i].coverage && frag->offsets.end == 8 + cases[i].coverage);
      if (!cases[i].coverage) {
         assert(child.canon.attr.hdr.argus_dsrvl8.qual & ARGUS_IPATTR_FRAG_INVALID);
         assert(child.canon.attr.invalid_fragment == ((123U << 16) | cases[i].off));
      }
   }
   puts("PASS: impossible IPv4 observations preserve the gap list; snaplen does not remove wire coverage");
   return 0;
}
