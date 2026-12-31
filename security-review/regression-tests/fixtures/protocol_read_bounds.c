/* The backing arrays are always fully allocated. Vary the declared wire or
 * snapshot boundary and check the parser's decision and committed cursor. */
#include <argus_config.h>
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <argus.h>
#include <argus_geneve.h>
#include <argus_gre.h>
#undef NDEBUG
#include <assert.h>
#include <unistd.h>

extern void *ArgusCreateIPv6Flow(struct ArgusModelerStruct *, struct ip6_hdr *);
extern unsigned short ArgusProcessUdpHdr(struct ArgusModelerStruct *, struct ip *, int);
extern int ArgusProcessGreHdr(struct ArgusModelerStruct *, struct ip *, int);
extern int ArgusProcessPPPoEHdr(struct ArgusModelerStruct *, char *, int);
extern void ArgusUpdateUDTState(struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char *);
extern void ArgusUpdateUDToEState(struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char *);
extern void ArgusInitTunnelPortNumbers(void);
extern u_char ArgusUpdateRTPState(struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char);
extern int ArgusCheckClientMessage(struct ArgusOutputStruct *, struct ArgusClientData *);

static void
set_bounds(struct ArgusModelerStruct *m, unsigned char *packet, int wire, int capture)
{
   m->ArgusThisUpHdr = packet;
   m->ArgusThisLength = wire;
   m->ArgusSnapLength = capture;
   m->ArgusThisSnapEnd = packet + capture;
}

static void
check_pppoe(struct ArgusModelerStruct *m)
{
   unsigned char session[64] = {0x11, 0, 0, 1, 0, 22, 0, 0x21};
   for (int compressed = 0; compressed <= 1; compressed++) {
      session[6] = compressed ? 0x21 : 0;
      set_bounds(m, session, sizeof(session), sizeof(session));
      assert(ArgusProcessPPPoEHdr(m, (char *)session, sizeof(session)) == ETHERTYPE_IP);
      assert(m->ArgusThisUpHdr == session + 8 - compressed);
      assert(m->ArgusThisSnapEnd == session + 28);
      assert(m->ArgusThisLength == 20 + compressed && m->ArgusSnapLength == m->ArgusThisLength);
   }
   session[6] = 0;
   for (int length = 0; length <= 1; length++) {
      session[5] = length;
      set_bounds(m, session, sizeof(session), sizeof(session));
      assert(!ArgusProcessPPPoEHdr(m, (char *)session, sizeof(session)));
   }
   session[5] = 60;
   set_bounds(m, session, sizeof(session), sizeof(session));
   assert(!ArgusProcessPPPoEHdr(m, (char *)session, sizeof(session)));
}

static void
check_udt(struct ArgusModelerStruct *m)
{
   uint32_t words[32] = {0};
   unsigned char state = ARGUS_STATUS;
   struct ArgusFlowStruct flow = {0};
   struct ArgusUDTObject *udt = &flow.canon.net.net_union.udt;
   flow.dsrs[ARGUS_NETWORK_INDEX] = &flow.canon.net.hdr;
   m->ArgusThisDir = 1;
   for (int ethernet = 0; ethernet <= 1; ethernet++) {
      unsigned int header = ethernet ? 16 + UDTOECONTROLPAD : 16;
      unsigned char *p = (unsigned char *)words;
      memset(words, 0, sizeof(words));
      if (ethernet) {
         p[0] = UDTOE_CONTROL_PACKET;
         p[UDTOECONTROLPAD] = UDTOE_CONTROL_PACKET | (UDTOE_CONTROL_ACK << 3);
      } else {
         p[0] = 0x80;
         p[1] = UDT_CONTROL_ACK;
      }
      for (int i = 0; i < 6; i++) words[header / 4 + i] = htonl(i + 1);
      for (int bytes = 0; bytes <= 24; bytes++) {
         memset(udt, 0, sizeof(*udt));
         set_bounds(m, p, header + 24, header + bytes);
         if (ethernet) ArgusUpdateUDToEState(m, &flow, &state);
         else ArgusUpdateUDTState(m, &flow, &state);
         assert(udt->src.ack == (bytes >= 4 ? 1 : 0));
         assert(udt->src.bsize == (bytes >= 16 ? 4 : 0));
         assert(udt->src.lcap == (bytes >= 24 ? 6 : 0));
      }
   }
}

static void
check_ipv6(struct ArgusModelerStruct *m)
{
   unsigned char packet[96] = {0};
   struct ip6_hdr *ip = (struct ip6_hdr *)packet;
   unsigned char *extension = (unsigned char *)(ip + 1);
   ip->ip6_vfc = 0x60;
   ip->ip6_nxt = IPPROTO_DSTOPTS;
   ip->ip6_plen = htons(16);
   extension[0] = IPPROTO_UDP;
   extension[1] = 0;
   set_bounds(m, packet, sizeof(packet), sizeof(packet));
   assert(ArgusCreateIPv6Flow(m, ip));
   assert(m->ArgusThisUpHdr == extension + 8 && m->ArgusSnapLength == 8);
   assert(m->ArgusThisIpHdr == ip);
   ip->ip6_plen = htons(8); /* no transport ports inside the payload */
   set_bounds(m, packet, sizeof(packet), sizeof(packet));
   assert(!ArgusCreateIPv6Flow(m, ip));
   ip->ip6_plen = htons(16);
   set_bounds(m, packet, sizeof(packet), sizeof(*ip) + 7);
   assert(!ArgusCreateIPv6Flow(m, ip));
   ip->ip6_nxt = IPPROTO_FRAGMENT;
   extension[1] = 1; /* reserved: must not change the fragment header size */
   set_bounds(m, packet, sizeof(packet), sizeof(packet));
   assert(ArgusCreateIPv6Flow(m, ip) && m->ArgusThisUpHdr == extension + 8);
   ip->ip6_nxt = IPPROTO_HOPOPTS;
   ip->ip6_plen = 0;
   extension[1] = 0;
   extension[2] = 0xc2; extension[3] = 4; extension[5] = 1; /* 65536 */
   set_bounds(m, packet, sizeof(*ip) + 65536, sizeof(packet));
   assert(ArgusCreateIPv6Flow(m, ip) && m->ArgusThisUpHdr == extension + 8);
   assert(m->ArgusThisLength == 65536 - 8 && m->ArgusSnapLength == sizeof(packet) - sizeof(*ip) - 8);
}

static void
check_tunnels(struct ArgusModelerStruct *m)
{
   unsigned char packet[256] = {0};
   struct ip *ip = (struct ip *)packet;
   struct udphdr *udp = (struct udphdr *)(ip + 1);
   unsigned char *body = (unsigned char *)(udp + 1);
   struct ArgusSystemFlow outer = {0};
   struct argus_geneve geneve = {.tflow = &outer};
   m->ArgusThisGeneve = &geneve;
   ip->ip_v = 4;
   ip->ip_hl = 5;
   ip->ip_p = IPPROTO_UDP;
   ip->ip_len = htons(sizeof(packet));
   udp->uh_dport = htons(6081);
   udp->uh_ulen = htons(sizeof(packet) - sizeof(*ip));
   body[0] = 32; /* exercise all six option-length bits */
   body[2] = 8;
   set_bounds(m, packet, sizeof(packet), sizeof(packet));
   assert(ArgusProcessUdpHdr(m, ip, sizeof(packet)) == ETHERTYPE_IP);
   assert(m->ArgusThisUpHdr == body + 8 + 128);
   udp->uh_ulen = htons(sizeof(*udp) + 8 + 127);
   set_bounds(m, packet, sizeof(packet), sizeof(packet));
   assert(!ArgusProcessUdpHdr(m, ip, sizeof(packet)) && m->ArgusThisUpHdr == packet);

   udp->uh_dport = htons(1701);
   udp->uh_ulen = htons(sizeof(*udp) + 10);
   memset(body, 0, 10);
   body[0] = 2; body[1] = 2; /* L2TPv2, offset present */
   body[7] = 1; /* one byte of padding */
   set_bounds(m, packet, sizeof(packet), sizeof(packet));
   assert(ArgusProcessUdpHdr(m, ip, sizeof(packet)) == ETHERTYPE_PPP);
   assert(m->ArgusThisUpHdr == body + 9 && m->ArgusSnapLength == 1);
   set_bounds(m, packet, sizeof(packet), body + 8 - packet);
   assert(!ArgusProcessUdpHdr(m, ip, sizeof(packet)) && m->ArgusThisUpHdr == packet);
   m->ArgusThisGeneve = NULL;
}

static void
check_gre(struct ArgusModelerStruct *m)
{
   unsigned char packet[52] = {0};
   struct ip6_hdr *ip = (struct ip6_hdr *)packet;
   struct ArgusSystemFlow outer = {0};
   struct argus_gre gre = {.tflow = &outer};
   ip->ip6_nxt = IPPROTO_GRE;
   ip->ip6_plen = htons(12);
   packet[40] = 0x20; /* optional key */
   packet[42] = 0x08; /* inner IPv4 */
   m->ArgusThisGre = &gre;
   for (int traffic = 0; traffic < 16; traffic++) {
      ip->ip6_vfc = 0x60 | traffic;
      set_bounds(m, packet, sizeof(packet), sizeof(packet));
      assert(ArgusProcessGreHdr(m, (struct ip *)ip, sizeof(packet)) == ETHERTYPE_IP);
      assert(m->ArgusThisUpHdr == packet + 48 && m->ArgusSnapLength == 4);
   }
   m->ArgusThisGre = NULL;
}

static void
check_rtp(struct ArgusModelerStruct *m)
{
   struct ArgusFlowStruct flow = {0};
   struct ArgusNetworkStruct *net = &flow.canon.net;
   unsigned char packet[32] = {0};
   struct rtphdr *rtp = (struct rtphdr *)packet;
   struct rtpexthdr *ext = (struct rtpexthdr *)(packet + sizeof(*rtp) + 4);
   rtp->rh_ver = 2; rtp->rh_x = 1; rtp->rh_cc = 1;
   rtp->rh_seq = htons(1); rtp->rh_ssrc = htonl(1);
   ext->length = htons(2);
   flow.dsrs[ARGUS_NETWORK_INDEX] = &net->hdr;
   net->hdr.subtype = ARGUS_RTP_FLOW;
   m->ArgusThisDir = 1;
   set_bounds(m, packet, 32, 32);
   ArgusUpdateRTPState(m, &flow, ARGUS_STATUS);
   rtp->rh_seq = htons(2);
   set_bounds(m, packet, 32, 32);
   ArgusUpdateRTPState(m, &flow, ARGUS_STATUS);
   assert(m->ArgusThisUpHdr == packet + 28 && m->ArgusThisLength == 4);
   set_bounds(m, packet, 32, 27);
   ArgusUpdateRTPState(m, &flow, ARGUS_STATUS);
   assert(!flow.dsrs[ARGUS_NETWORK_INDEX] && m->ArgusThisUpHdr == packet);
}

static void
check_filter(void)
{
   struct ArgusRecordStruct record = {0};
   nff_int64 sample = 17;
   struct nff_insn code[] = {{.code = NFF_LD|NFF_L|NFF_IND}, {.code = NFF_RET|NFF_A}};
   memcpy(&record, &sample, sizeof(sample));
   assert(ArgusFilterOrig(code, &record, 8, 8) == 17);
   assert(ArgusFilterOrig(code, &record, 8, 7) == -1);
   code[0].data.k = (nff_int64)1 << 32;
   assert(ArgusFilterOrig(code, &record, 8, 8) == -1);
   code[0].data.k = -1;
   assert(ArgusFilterOrig(code, &record, 8, 8) == -1);

   const int widths[] = {NFF_B, NFF_H, NFF_W, NFF_L};
   struct nff_insn indexed[] = {{.code = NFF_LDX|NFF_IMM}, {0}, {.code = NFF_RET|NFF_A}};
   for (unsigned i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
      const int size = 1 << i;
      indexed[1].code = NFF_LD | widths[i] | NFF_IND;
      indexed[0].data.k = -1;
      assert(ArgusFilterOrig(indexed, &record, 8, 8) == -1);
      indexed[0].data.k = 8 - size;
      assert(ArgusFilterOrig(indexed, &record, 8, 8) != -1);
      indexed[0].data.k++;
      assert(ArgusFilterOrig(indexed, &record, 8, 8) == -1);
      code[0].code = NFF_LD | widths[i] | NFF_ABS;
      code[0].data.k = -1;
      assert(ArgusFilterOrig(code, &record, 8, 8) == -1);
   }
}

static void
check_command(void)
{
   struct ArgusClientData client = {0};
   char command[MAXSTRLEN];
   int sockets[2];
   memset(command, ' ', sizeof(command));
   memcpy(command, "START: ", 7);
   assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
   assert(write(sockets[0], command, sizeof(command)) == sizeof(command));
   client.fd = sockets[1];
   assert(ArgusCheckClientMessage(NULL, &client) == 0 && client.ArgusClientStart == 1);
   close(sockets[0]); close(sockets[1]);
}

int
main(void)
{
   struct ArgusModelerStruct model = {0};
   struct ArgusSystemFlow flow = {0};
   struct ArgusDumpStruct dump = {0};
   ArgusDumpTask = &dump;
   model.ArgusThisFlow = &flow;
   model.ArgusFlowKey = ARGUS_FLOW_KEY_CLASSIC5TUPLE;
   ArgusInitTunnelPortNumbers();
   check_ipv6(&model);
   check_pppoe(&model);
   check_udt(&model);
   check_tunnels(&model);
   check_gre(&model);
   check_rtp(&model);
   check_filter();
   check_command();
   puts("PASS: IPv6, UDP tunnels, RTP, filter and command read bounds");
   return 0;
}
