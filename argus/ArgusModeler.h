/*
 * Argus-5.0 Software.  Argus files - Modeler Includes
 * Copyright (c) 2000-2024 QoSient, LLC
 * All rights reserved.
 *
 * This program is free software, released under the GNU General
 * Public License; you can redistribute it and/or modify it under the terms
 * of the GNU General Public License as published by the Free Software
 * Foundation; either version 3, or any later version.
 *
 * Other licenses are available through QoSient, LLC.
 * Inquire at info@qosient.com.
 *
 * This program is distributed WITHOUT ANY WARRANTY; without even the
 * implied warranty of * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
 * See the * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 *
 * Written by Carter Bullard
 * QoSient, LLC
 *
 */

/* 
 * $Id: //depot/gargoyle/argus/argus/ArgusModeler.h#8 $
 * $DateTime: 2016/02/23 00:04:12 $
 * $Change: 3099 $
 */


#ifndef ArgusModeler_h
#define ArgusModeler_h

#define ARGUS_MODELER_CLONE	0x40000

#define ARGUS_MARSTATUSTIMER	"60"
#define ARGUS_MARINTERFACETIMER	"0"
#define ARGUS_FARSTATUSTIMER	"5"

#define ARGUS_INITIMEOUT	5
#define ARGUS_IPTIMEOUT		30 
#define ARGUS_ARPTIMEOUT	5 
#define ARGUS_TCPTIMEOUT	60
#define ARGUS_TCPFALLOWTIMEOUT	7200
#define ARGUS_ICMPTIMEOUT	5
#define ARGUS_IGMPTIMEOUT	30
#define ARGUS_OTHERTIMEOUT	30
#define ARGUS_FRAGTIMEOUT	5

#define ARGUS_MINSNAPLEN	96
#define ARGUS_MINIPHDRLEN	20
#define ARGUS_HASHTABLESIZE	0x1000000
#define ARGUS_DEFAULT_FLOW_LIMIT 1000000U
#ifndef ARGUS_CISCO_TEMPLATE_SOURCE_MAX
#define ARGUS_CISCO_TEMPLATE_SOURCE_MAX 256
#endif
#define ARGUS_DEFAULT_CISCO_SENDER_LIMIT ((ARGUS_CISCO_TEMPLATE_SOURCE_MAX >= 8) ? ARGUS_CISCO_TEMPLATE_SOURCE_MAX / 8 : 1)
#define ARGUS_DEFAULT_CISCO_EXPANSION 512U
#define ARGUS_DEFAULT_CISCO_QUEUE_BYTES (8U * 1024 * 1024)

#define ARGUS_REQUEST		0x01
#define ARGUS_REPLY		0x02

#define ARGUS_RTP_PCMU		0
#define ARGUS_RTP_1016		1
#define ARGUS_RTP_G726		2
#define ARGUS_RTP_GSM		3
#define ARGUS_RTP_G723		4
#define ARGUS_RTP_DVI4_8K	5
#define ARGUS_RTP_DVI4_16K	6
#define ARGUS_RTP_PCMA		8
#define ARGUS_RTP_G722		9
#define ARGUS_RTP_L16_STEREO	10
#define ARGUS_RTP_L16_MONO	11
#define ARGUS_RTP_QCELP		12
#define ARGUS_RTP_MPA		14
#define ARGUS_RTP_G728		15
#define ARGUS_RTP_DVI4_11K	16
#define ARGUS_RTP_DVI4_22K	17
#define ARGUS_RTP_G729		18
#define ARGUS_RTP_CELB		25
#define ARGUS_RTP_JPEG		26
#define ARGUS_RTP_NV		28
#define ARGUS_RTP_H261		31
#define ARGUS_RTP_MPV		32
#define ARGUS_RTP_MP2T		33
#define ARGUS_RTP_H263		34

#define ARGUS_SSH_MONITOR       0x20000

#define ARGUS_ETHER_HDR		1
#define ARGUS_802_11_HDR	2

#define ARGUS_DEBUG		0xFF

#define ARGUS_RECORD_WRITTEN	0x00000001
#define ARGUS_MAX_TIMEOUT	65534
#define ARGUS_MAX_TCP_FALLOW	65533
#define ARGUSTIMEOUTQS		(ARGUS_MAX_TIMEOUT + 1)

#define ARGUS_CLNS    129
#define ARGUS_ESIS    130
#define ARGUS_ISIS    131
#define ARGUS_NULLNS  132

#define ARGUS_L2TP_PROTO	384
#define ARGUS_VXLAN_PROTO	385
#define ARGUS_GENEVE_PROTO	386

/* True if  "l" bytes of "var" were captured */
#define BYTESCAPTURED(m, var, l) ((u_char *)&(var) <= m->ArgusThisSnapEnd - (l))

/* True if "var" was captured */
#define STRUCTCAPTURED(m, var) BYTESCAPTURED(m, var, sizeof(var))

/* Bail if "l" bytes of "var" were not captured */
#define BYTESCHECK(m, var, l) if (!BYTESCAPTURED(m, var, l)) goto trunc

/* Bail if "var" was not captured */
#define STRUCTCHECK(m, var) BYTESCHECK(m, var, sizeof(var))

#define LENCHECK(m, l) { if ((l) > len) goto bad; BYTESCHECK(m, *cp, l); }

#define ARGUS_MAX_PROTOCOLS	512


#if defined(ARGUS_THREADS)
#include <pthread.h>
#endif

#include <argus_encapsulations.h>

#include <syslog.h>
#include <sys/types.h>
#include <sys/time.h>
#include <stdint.h>
#include <stdio.h>
#include <netinet/in.h>
#include <net/ppp.h>

#if defined(HAVE_SOLARIS) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
#include <sys/socket.h>

#if !defined(__OpenBSD__) || (defined(__OpenBSD__) && !defined(_NET_IF_H_))
#include <net/if.h>
#define _NET_IF_H_
#endif
#endif

#if !defined(__OpenBSD__) || (defined(__OpenBSD__) && !defined(_NETINET_IF_SYSTEM_H_))
#include <netinet/in_systm.h>
#define _NETINET_IF_SYSTEM_H_
#endif

#if !defined(__OpenBSD__)
#include <netinet/if_ether.h>
#endif

#ifndef _NETINET_IP_H_
#include <netinet/ip.h>
#define _NETINET_IP_H_
#endif

#ifndef _NETINET_IPV6_H_
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#define _NETINET_IPV6_H_
#endif

#ifndef _NETINET_UDP_H_
#include <netinet/udp.h>
#define _NETINET_UDP_H_
#endif

#include <netinet/tcp.h>
#include <netinet/ip_icmp.h>
#include <netinet/igmp.h>
#include <netinet/rtp.h>
#include <stdatomic.h>

#include <argus_def.h>
#include <argus_out.h>

struct AHHeader {
   unsigned char  nxt, len;
   unsigned short pad;
   unsigned int   spi, replay, data;
};

struct ArgusHashStruct {
   unsigned int len, bucket;
   uint64_t table_hash;           /* Private to the sensor, never exported. */
   unsigned int key[24];
};

struct ArgusSipState {
   uint64_t v0, v1, v2, v3;
};

static inline struct ArgusSipState
ArgusSipInit(uint64_t k0, uint64_t k1)
{
   struct ArgusSipState s = {
      UINT64_C(0x736f6d6570736575) ^ k0, UINT64_C(0x646f72616e646f6d) ^ k1,
      UINT64_C(0x6c7967656e657261) ^ k0, UINT64_C(0x7465646279746573) ^ k1
   };
   return s;
}
 
struct ArgusHashTableHeader {
   struct ArgusHashTableHeader *nxt, *prv;
   struct ArgusHashTable *htbl;
   void *object;
   /* Links, hash and a four-word key fit in the first 64 bytes on LP64. */
   struct ArgusHashStruct hstruct;
};


#define ARGUSHASHTABLETRACK	0x01

struct ArgusHashTable {
   unsigned int size;
   int status;
   int bins, items;
   struct ArgusHashTableHeader **array;
#if defined(ARGUS_THREADS)
   pthread_mutex_t lock;
#endif
};

#define ARGUS_MAX_MPLS_LABELS	4

struct ArgusKeyStrokeConf {
   int status, state, n_min;
   int dc_min, dc_max, gs_max;
   int ds_min, ds_max, gpc_max;
   int ic_min, lcs_max;
   float icr_min, icr_max;
};

struct ArgusControlProtocols {
   char tcpport[0x10000];
   char udpport[0x10000];
};

struct ArgusPrpRctPacketState {
   /* Per-packet RCT classification.  This remains distinct from the
    * supervision sequence carried in the EtherType 0x88fb payload. */
   unsigned char status;
   unsigned char lan_id;
   unsigned short sequence;
   unsigned int offset;
   unsigned int frame_length;
   unsigned char version;
};

struct ArgusPrpSupervisionPacketState {
   unsigned char status;
   unsigned char path;
   unsigned char node_mode;
   unsigned char pad;
   unsigned short version;
   unsigned short sequence;
   unsigned int flags;
   unsigned char reporter[6];
   unsigned char node_a[6];
   unsigned char node_b[6];
   unsigned char redbox[6];
   unsigned char vdan[6];
};

struct ArgusPrpPacketState {
   struct ArgusPrpRctPacketState rct;
   struct ArgusPrpSupervisionPacketState supervision;
};


struct ArgusModelerStruct {
   int state, status;
#if defined(ARGUS_THREADS)
   pthread_t thread;
   pthread_mutex_t lock;
#endif

   struct ArgusSourceStruct *ArgusSrc;
   struct ArgusQueueStruct *ArgusStatusQueue;
   struct ArgusQueueStruct *ArgusCiscoTemplateQueue;
   struct ArgusListStruct *ArgusOutputList;
   struct ArgusHashTable *ArgusHashTable;
   struct ArgusSystemFlow  *ArgusThisFlow;
   struct ArgusHashStruct *hstruct;

   unsigned int ArgusTransactionNum;

   unsigned int ArgusThisInterface;
   unsigned int ArgusThisEncaps;
   unsigned int ArgusThisEncapsLength;
   unsigned int ArgusThisNetworkFlowType;
   unsigned int ArgusThisAppFlowType;
   int ArgusThisMplsLabelIndex;
   unsigned int ArgusThisMplsLabel;
   unsigned int ArgusThisVxLanVni;
   unsigned int ArgusThisPacket8021QEncaps;
   unsigned char ArgusFlowType, ArgusFlowKey;
   unsigned short ArgusOptionIndicator;

   int ArgusInProtocol, ArgusMatchProtocol;
   int ArgusThisDir, ArgusTrackDuplicates;

   struct ArgusKeyStrokeConf ArgusKeyStroke;
   struct ArgusUniStats *ArgusThisStats;
 
   struct ether_header *ArgusThisEpHdr;
   struct argus_llc *ArgusThisLLC;
   struct argus_gre *ArgusThisGre;
   struct argus_geneve *ArgusThisGeneve;
   struct ArgusPrpPacketState ArgusThisPrp;

   void *ArgusThisMacHdr;
   void *ArgusThisIpHdr; 
   struct ip6_frag *ArgusThisIpv6Frag;
   void *ArgusThisNetworkHdr;

   unsigned char *ArgusThisPacket;
   unsigned char *ArgusThisUpHdr;
   unsigned char *ArgusThisSnapEnd;
 
   int ArgusControlMonitor;
   struct ArgusControlProtocols *cps;

   int ArgusHashTableSize;

   int ArgusSnapLength;
   int ArgusGenerateTime;
   int ArgusGeneratePacketSize;
   int ArgusGeneratePacketSizeHisto;

   int ArgusThisLength;
   int ArgusThisFragmentLength; /* validated wire coverage, before transport parsing */
   int ArgusThisBytes;
 
   struct timeval ArgusGlobalTime;
   struct timeval ArgusStartTime;
   struct timeval ArgusUpdateInterval;
   struct timeval ArgusUpdateTimer;

   long long ival;
 
   long long ArgusTotalPacket;
   long long ArgusTotalFrags;
   long long ArgusTotalIPPkts;
   long long ArgusLastIPPkts;
 
   long long ArgusTotalNonIPPkts;
   long long ArgusLastNonIPPkts;
 
   atomic_llong ArgusTotalNewFlows;
   long long ArgusLastNewFlows;
   long long ArgusTotalClosedFlows;
   long long ArgusLastClosedFlows;
 
   long long ArgusTotalIPFlows;
   long long ArgusLastIPFlows;
 
   long long ArgusTotalNonIPFlows;
   long long ArgusLastNonIPFlows;
 
   long long ArgusTotalCacheHits;
   long long ArgusTotalRecords;
   long long ArgusTotalSends;
   long long ArgusTotalQueued;
   long long ArgusTotalBadSends;
   long long ArgusLastRecords;
 
   long long ArgusTotalUpdates;
   long long ArgusLastUpdates;

   struct timeval ArgusReplayOrigin;
   int64_t ArgusReplayStartNs;
 
   int ArgusMajorVersion;
   int ArgusMinorVersion;
   int ArgusSnapLen;
 
   int ArgusEncapsCapture;
   int ArgusTunnelParsing;
   int ArgusTunnelInfo;
   int ArgusTunnelDiscovery;
   int ArgusOSFingerPrinting;
   int ArgusUserDataLen;
   int ArgusAflag, ArgusTCPflag, Argusmflag;
   int ArgusPrp0Heuristic;
   int ArgusHashflag, ArgusCreationTime;
   int ArgusSelfSynchronize, vflag;

   int ArgusIPTimeout;
   int ArgusTCPTimeout;
   int ArgusTCPFallowTimeout;
   int ArgusICMPTimeout;
   int ArgusIGMPTimeout;
   int ArgusFRAGTimeout;
   int ArgusARPTimeout;
   int ArgusOtherTimeout;

   int ArgusReportAllTime;
   int ArgusResponseStatus;

   struct timeval ArgusFarReportInterval;
   struct timeval ArgusQueueInterval;
   struct timeval ArgusListenInterval;

   unsigned int ArgusSeqNum;
   unsigned int ArgusLocalNet;
   unsigned int ArgusNetMask;
   unsigned int ArgusLink;

   struct ArgusQueueStruct *ArgusTimeOutQueues;
   struct ArgusQueueStruct *ArgusTimeOutQueue[ARGUSTIMEOUTQS];
   _Atomic(struct ArgusQueueStruct *) ArgusFallowQueue;
   struct ArgusSipState ArgusFlowHashInit;  /* Inherited by each source model. */
   uint32_t ArgusAesRoundKeys[11][4];
   int ArgusUseAesHash;
   unsigned int ArgusCiscoSenderLimit;
   unsigned int ArgusCiscoExpansion, ArgusCiscoQueueBytes;
   uint64_t ArgusCiscoSenderDenials, ArgusCiscoPoolDenials;
};

void ArgusInitFlowHash(struct ArgusModelerStruct *, const uint64_t secret[4]);

/* Coverage is in IPv4 payload bytes, independent of the capture snaplen. */
static inline int
ArgusIPv4FragmentLength(const struct ip *ip, int wire)
{
   int header = ip->ip_hl * 4;
   int total = ntohs(ip->ip_len);
   int length = total - header;
   int offset = (ntohs(ip->ip_off) & 0x1fff) * 8;
   if (header < ARGUS_MINIPHDRLEN || length <= 0 || total > wire ||
       offset + length > UINT16_MAX - ARGUS_MINIPHDRLEN)
      return 0;
   return length;
}

/* The length counters are relative to the current protocol header. */
static inline int
ArgusAvailableBytes(const struct ArgusModelerStruct *model, const unsigned char *header)
{
   int length = model->ArgusThisLength;
   if (model->ArgusSnapLength < length)
      length = model->ArgusSnapLength;
   if (length <= 0 || !header || !model->ArgusThisSnapEnd || header >= model->ArgusThisSnapEnd)
      return 0;
   if (model->ArgusThisSnapEnd - header < length)
      length = model->ArgusThisSnapEnd - header;
   return length;
}

#include <ArgusUtil.h>
#include <ArgusSource.h>
#include <ArgusOutput.h>
#include <argus_isis.h>
 
struct ArgusTimeStats {
   unsigned int n;
   float minval, maxval, sum;
   long long sumsqrd;
};

struct ArgusTimeStat {
   struct timeval lasttime;
   struct ArgusTimeStats act, idle;
};


#define ARGUS_NUM_KEYSTROKE_PKTS	8
#define ARGUS_KEYSTROKE_NONE		0
#define ARGUS_KEYSTROKE_TENTATIVE	1
#define ARGUS_KEYSTROKE_KNOWN		2

struct ArgusKeyStrokePacket {
   int status, n_pno;
   struct ArgusTime ts;
   unsigned int seq;
   long long intpkt;
};

struct ArgusKeyStrokeData {
   struct ArgusKeyStrokePacket pkts[ARGUS_NUM_KEYSTROKE_PKTS];
};

struct ArgusKeyStrokeState {
   int status, n_pkts, n_strokes, prev_pno;
   struct ArgusKeyStrokeData *data; /* optional storage owned by the flow */
   struct ArgusTime prev_c_ts, prev_s_ts;
};

struct ArgusPrpPending {
   long long time_us;
   unsigned short sequence;
   unsigned char lan_id;   /* zero means empty; all sequence values are valid */
   unsigned char version;
};

struct ArgusFlowStruct {
   struct ArgusQueueHeader qhdr;
   struct ArgusHashTableHeader htblbuf;
   unsigned int state, status, dsrindex;
   unsigned short sipid, dipid;

   struct ArgusDSRHeader *dsrs[ARGUSMAXDSRTYPE];
   struct ArgusQueueStruct frag;
   struct ArgusFragmentCapture *frag_capture; /* private to the sensor; never serialized */


   unsigned short trans, timeout;
   unsigned short userlen;
   signed char srcint, dstint;
   struct ArgusLocalityObservation *locality; /* optional, current report only */


   struct ArgusTimeStat stime, dtime;
   struct ArgusPrpPending prp_pending[2]; /* survives report-window reset */
   struct ArgusKeyStrokeState skey;
   struct ArgusCanonRecord canon;
};

void setArgusFlowLimit(unsigned int);
void ArgusAppendUserData(struct ArgusFlowStruct *, int, const unsigned char *, int, unsigned char);
void ArgusCaptureFirstIPv4Fragment(struct ArgusModelerStruct *, struct ArgusFlowStruct *, struct ArgusFlowStruct *, const struct ip *, int);
void ArgusFreeFragmentCapture(struct ArgusFlowStruct *);
struct ArgusFlowCacheStats ArgusGetFlowCacheStats(void);
struct ArgusFlowStruct *ArgusAllocFlow(int);
void ArgusQueueOutput(struct ArgusListStruct *, struct ArgusRecordStruct *);
/* Discriminator in ArgusQueueHeader.status; ordinary live flows have zero. */
#define ARGUS_QUEUE_INTERFACE_MAR 1
void ArgusFinishInterfaceMarker(struct ArgusQueueHeader *, struct ArgusListStruct *);

#define MAX_PORT_ALG_TYPES	4
struct ArgusTransportRoutines {
   char *field;
   int proto;
   unsigned short type, port;
   unsigned short (*parse)(struct ArgusModelerStruct *, void *ptr);
};

#if defined(ArgusModeler)

#if defined(LBL_ALIGN)
#define ARGUS_MAXALIGNBUF  65536
unsigned char ArgusAlignBuffer[ARGUS_MAXALIGNBUF], *ArgusAlignBuf = ArgusAlignBuffer;
#endif

struct ArgusModelerStruct *ArgusModel = NULL;
struct ArgusModelerStruct *ArgusModelTemplate = NULL;

struct argus_llc ArgusThisLLCBuffer;

unsigned char argusDSRTypes [ARGUSMAXDSRTYPE] = {
   ARGUS_TRANSPORT_DSR, ARGUS_FLOW_DSR, ARGUS_TIME_DSR,
   ARGUS_METER_DSR, ARGUS_AGR_DSR,
};


struct timeval ArgusQueueTime = {0, 0};
struct timeval ArgusQueueInterval = {0, 50000};
struct timeval ArgusListenTime = {0, 0};
struct timeval ArgusListenInterval = {0, 250000};

typedef unsigned short (*pproc)(struct ArgusModelerStruct *, void *ptr);
pproc ArgusTransportParseRoutines [0x10000];
void ArgusInitTunnelPortNumbers (void);

struct ArgusModelerStruct *ArgusNewModeler(void);
struct ArgusModelerStruct *ArgusCloneModeler(struct ArgusModelerStruct *);

void ArgusInitModeler(struct ArgusModelerStruct *);
void ArgusCloseModeler(struct ArgusModelerStruct *);

int ArgusProcessEtherPacket (struct ArgusModelerStruct *, struct ether_header *, int, struct timeval *);
int ArgusProcessIpPacket (struct ArgusModelerStruct *, struct ip *, int, struct timeval *);
extern int ArgusProcessEtherHdr (struct ArgusModelerStruct *, struct ether_header *, int);

unsigned short ArgusDiscoverNetworkProtocol (unsigned char *);
void ArgusParseMPLSLabel (unsigned int, unsigned int *, unsigned char *, unsigned char *, unsigned char *);

void ArgusSendFlowRecord (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char);

struct ArgusFlowStruct *ArgusNewFlow (struct ArgusModelerStruct *, struct ArgusSystemFlow *, struct ArgusHashStruct *, struct ArgusQueueStruct *);
extern struct ArgusFlowStruct *ArgusNewFragFlow (void);

void ArgusTallyStats (struct ArgusModelerStruct *, struct ArgusFlowStruct *);
void ArgusTallyTime (struct ArgusFlowStruct *, unsigned char);

unsigned short ArgusParseIPOptions (struct ArgusModelerStruct *, unsigned char *, int);

void setArgusHashTableSize (struct ArgusModelerStruct *model, int value);
void setArgusIpTimeout (struct ArgusModelerStruct *model, int value);
void setArgusTcpTimeout (struct ArgusModelerStruct *model, int value);
void setArgusTcpFallowTimeout (struct ArgusModelerStruct *model, int value);
void setArgusIcmpTimeout (struct ArgusModelerStruct *model, int value);
void setArgusIgmpTimeout (struct ArgusModelerStruct *model, int value);
void setArgusFragTimeout (struct ArgusModelerStruct *model, int value);
void setArgusArpTimeout (struct ArgusModelerStruct *model, int value);
void setArgusOtherTimeout (struct ArgusModelerStruct *model, int value);

void setArgusEncapsCapture (struct ArgusModelerStruct *model, char *);
int getArgusEncapsCapture (struct ArgusModelerStruct *model);

void setArgusTunnelParsing (struct ArgusModelerStruct *model, char *);
void setArgusTunnelInformation (struct ArgusModelerStruct *model, char *);

int getArgusHashTableSize (struct ArgusModelerStruct *model);

void setArgusSynchronize (struct ArgusModelerStruct *, int);

int getArgusKeystroke(struct ArgusModelerStruct *);
void setArgusKeystroke(struct ArgusModelerStruct *, int);
void setArgusKeystrokeVariable(struct ArgusModelerStruct *, char *);

int getArgusOSFingerPrinting (struct ArgusModelerStruct *);
void setArgusOSFingerPrinting (struct ArgusModelerStruct *, int);

extern void setArgusPacketCaptureProtocols(struct ArgusDumpStruct *, char *);
void setArgusControlPlaneProtocols(struct ArgusModelerStruct *, char *);

int getArgusTunnelDiscovery (struct ArgusModelerStruct *);
void setArgusTunnelDiscovery (struct ArgusModelerStruct *, int);

int getArgusTrackDuplicates (struct ArgusModelerStruct *);
void setArgusTrackDuplicates (struct ArgusModelerStruct *, int);

void setArgusFlowKey(struct ArgusModelerStruct *, int);
void setArgusFlowType(struct ArgusModelerStruct *, int);

int getArgusAflag(struct ArgusModelerStruct *);
void setArgusAflag(struct ArgusModelerStruct *, int);
int getArgusTCPflag(struct ArgusModelerStruct *);
void setArgusTCPflag(struct ArgusModelerStruct *, int);
int getArgusHashflag(struct ArgusModelerStruct *);
void setArgusHashflag(struct ArgusModelerStruct *, int);
int getArgusCreationTime(struct ArgusModelerStruct *);
void setArgusCreationTime(struct ArgusModelerStruct *, int);
int getArgusmflag(struct ArgusModelerStruct *);
void setArgusmflag(struct ArgusModelerStruct *, int);
int getArgusUserDataLen(struct ArgusModelerStruct *);
void setArgusUserDataLen(struct ArgusModelerStruct *, int);
int getArgusControlMonitor(struct ArgusModelerStruct *);
void setArgusControlMonitor(struct ArgusModelerStruct *);

int getArgusGenerateTime(struct ArgusModelerStruct *);
void setArgusGenerateTime(struct ArgusModelerStruct *, int);
int getArgusGeneratePacketSize(struct ArgusModelerStruct *);
void setArgusGeneratePacketSize(struct ArgusModelerStruct *, int);
int getArgusGeneratePacketSizeHisto(struct ArgusModelerStruct *);
void setArgusGeneratePacketSizeHisto(struct ArgusModelerStruct *, int);
void setArgusTimeReport(struct ArgusModelerStruct *, int);

struct timeval *getArgusQueueInterval(struct ArgusModelerStruct *);
struct timeval *getArgusListenInterval(struct ArgusModelerStruct *);


extern struct udt_control_handshake *ArgusThisUdtHshake;
extern int ArgusParseUDTHeader (struct ArgusModelerStruct *, struct udt_header *, unsigned int *);

int getArgusdflag(struct ArgusModelerStruct *);
void setArgusdflag(struct ArgusModelerStruct *, int);

void setArgusLink(struct ArgusModelerStruct *, unsigned int);
void ArgusModelerCleanUp (struct ArgusModelerStruct *);
void ArgusFlushStatusQueue(struct ArgusModelerStruct *);

void *ArgusCreateFlow (struct ArgusModelerStruct *, void *, int);
struct ArgusSystemFlow *ArgusCreateArpFlow (struct ArgusModelerStruct *, struct ether_header *);
struct ArgusSystemFlow *ArgusCreateESPv6Flow (struct ArgusModelerStruct *, struct ip6_hdr *);
struct ArgusSystemFlow *ArgusCreateESPFlow (struct ArgusModelerStruct *, struct ip *);
struct ArgusSystemFlow *ArgusCreateLcpFlow (struct ArgusModelerStruct *, struct lcp_hdr *);
struct ArgusSystemFlow *ArgusCreateICMPv6Flow (struct ArgusModelerStruct *, struct icmp6_hdr *);
struct ArgusSystemFlow *ArgusCreateICMPFlow (struct ArgusModelerStruct *, struct ip *);
struct ArgusSystemFlow *ArgusCreateIGMPv6Flow (struct ArgusModelerStruct *, struct igmp *);
struct ArgusSystemFlow *ArgusCreateIGMPFlow (struct ArgusModelerStruct *, struct ip *);
struct ArgusSystemFlow *ArgusCreateFRAGFlow (struct ArgusModelerStruct *, void *, unsigned short);
struct ArgusSystemFlow *ArgusCreateIsisFlow (struct ArgusModelerStruct *model, struct isis_common_header *header);
struct ArgusSystemFlow *ArgusCreateUDTFlow (struct ArgusModelerStruct *, struct udt_header *);
struct ArgusSystemFlow *ArgusCreate80211Flow (struct ArgusModelerStruct *model, void *ptr);

void ArgusUpdateBasicFlow (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char);

void *ArgusQueueManager(void *); 

int ArgusCreateFlowKey (struct ArgusModelerStruct *, struct ArgusSystemFlow *, struct ArgusHashStruct *);
struct ArgusFlowStruct *ArgusFindFlow (struct ArgusModelerStruct *, struct ArgusHashStruct *);

void ArgusICMPMappedFlowRecord (struct ArgusFlowStruct *, struct ArgusRecord *, unsigned char);

int ArgusFlowPacketDuplicate (struct ArgusModelerStruct *, struct ArgusFlowStruct *);

struct ArgusFlowStruct *ArgusUpdateState (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char, unsigned char);
struct ArgusFlowStruct *ArgusUpdateFlow (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char, unsigned char);
void ArgusUpdateAppState (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char);

void ArgusModelTransmit (void);

int ArgusUpdateTime (struct ArgusModelerStruct *);
void ArgusTimeOut(struct ArgusFlowStruct *);

int getArgusMajorVersion(struct ArgusModelerStruct *);
void setArgusMajorVersion(struct ArgusModelerStruct *, int);

int getArgusMinorVersion(struct ArgusModelerStruct *);
void setArgusMinorVersion(struct ArgusModelerStruct *, int);

int getArgusManReportInterval(struct ArgusModelerStruct *);
void setArgusManReportInterval(struct ArgusModelerStruct *, int);

struct timeval *getArgusFarReportInterval(struct ArgusModelerStruct *);
void setArgusFarReportInterval(struct ArgusModelerStruct *, char *);

int getArgusResponseStatus(struct ArgusModelerStruct *);
void setArgusResponseStatus(struct ArgusModelerStruct *, int value);

int getArgusIpTimeout(struct ArgusModelerStruct *);
void setArgusIpTimeout(struct ArgusModelerStruct *, int);

int getArgusTcpTimeout(struct ArgusModelerStruct *);
void setArgusTcpTimeout(struct ArgusModelerStruct *, int);
void setArgusTcpFallowTimeout(struct ArgusModelerStruct *, int);

int getArgusIcmpTimeout(struct ArgusModelerStruct *);
void setArgusIcmpTimeout(struct ArgusModelerStruct *, int);

int getArgusIgmpTimeout(struct ArgusModelerStruct *);
void setArgusIgmpTimeout(struct ArgusModelerStruct *, int);

int getArgusFragTimeout(struct ArgusModelerStruct *);
void setArgusFragTimeout(struct ArgusModelerStruct *, int);

int getArgusArpTimeout(struct ArgusModelerStruct *);
void setArgusArpTimeout(struct ArgusModelerStruct *, int);

int getArgusOtherTimeout(struct ArgusModelerStruct *);
void setArgusOtherTimeout(struct ArgusModelerStruct *, int);

int getArgusHashTableSize (struct ArgusModelerStruct *);

unsigned int getArgusLocalNet(struct ArgusModelerStruct *);
void setArgusLocalNet(struct ArgusModelerStruct *, unsigned int);

unsigned int getArgusNetMask(struct ArgusModelerStruct *);
void setArgusNetMask(struct ArgusModelerStruct *, unsigned int);

void setArgusEncapsCapture (struct ArgusModelerStruct *model, char *);
int getArgusEncapsCapture (struct ArgusModelerStruct *model);

void ArgusSystemTimeout (struct ArgusModelerStruct *);
 
struct ArgusRecord *ArgusGenerateRecord (struct ArgusModelerStruct *, struct ArgusRecordStruct *, unsigned char, struct ArgusRecord *);
struct ArgusRecordStruct *ArgusGenerateListRecord (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char);
struct ArgusRecordStruct *ArgusCopyRecordStruct (struct ArgusRecordStruct *);

extern void ArgusTCPFlowRecord (struct ArgusNetworkStruct *, unsigned char);
extern void ArgusIBFlowRecord (struct ArgusNetworkStruct *, unsigned char);
extern void ArgusESPFlowRecord (struct ArgusNetworkStruct *, unsigned char);
extern void ArgusLCPFlowRecord (struct ArgusNetworkStruct *, unsigned char);
extern void ArgusUpdateTCPState (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char *);
extern void ArgusUpdateUDPState (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char *);
extern void ArgusUpdateArpState (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char *);
extern  int ArgusUpdateFRAGState (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char, unsigned short);
extern void ArgusUpdateESPState (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char *);


extern unsigned short ArgusParseVxLan (struct ArgusModelerStruct *, void *);
extern unsigned short ArgusParseGeneve (struct ArgusModelerStruct *, void *);
extern unsigned short ArgusParseL2TP  (struct ArgusModelerStruct *, void *);


struct ArgusTransportRoutines
RaPortAlgorithmTable[MAX_PORT_ALG_TYPES] = {
#define ARGUS_PARSE_L2TP	0
   { "l2tp",  ARGUS_L2TP_PROTO, ARGUS_PARSE_L2TP,  1701, ArgusParseL2TP},
#define ARGUS_PARSE_VXLAN	1
   { "vxlan", ARGUS_VXLAN_PROTO, ARGUS_PARSE_VXLAN, 4789, ArgusParseVxLan},
   { "vxlan", ARGUS_VXLAN_PROTO, ARGUS_PARSE_VXLAN, 8472, ArgusParseVxLan},
#define ARGUS_PARSE_GENEVE	2
   { "geneve", ARGUS_GENEVE_PROTO, ARGUS_PARSE_GENEVE, 6081, ArgusParseGeneve},
};


#else /* #if defined(ArgusModeler) */

extern struct ArgusModelerStruct *ArgusModel;
extern struct ArgusModelerStruct *ArgusModelTemplate;
extern struct argus_llc ArgusThisLLCBuffer;
extern struct ArgusTransportRoutines RaPortAlgorithmTable[];

#if defined(LBL_ALIGN)
extern unsigned char *ArgusAlignBuf;
#endif

#if defined(Argus)
void clearArgusConfiguration (struct ArgusModelerStruct *);
#endif

typedef unsigned short (*pproc)(void *ptr);
extern pproc ArgusTransportParseRoutines [];

extern struct ArgusModelerStruct *ArgusNewModeler(void);
extern struct ArgusModelerStruct *ArgusCloneModeler(struct ArgusModelerStruct *);

extern void ArgusInitModeler(struct ArgusModelerStruct *);
extern void ArgusCloseModeler(struct ArgusModelerStruct *);

extern int ArgusProcessEtherPacket (struct ArgusModelerStruct *, struct ether_header *, int, struct timeval *);
extern int ArgusProcessIpPacket (struct ArgusModelerStruct *, struct ip *, int, struct timeval *);
extern int ArgusProcessEtherHdr (struct ArgusModelerStruct *, struct ether_header *, int);

extern unsigned short ArgusDiscoverNetworkProtocol (unsigned char *);
extern void ArgusParseMPLSLabel (unsigned int, unsigned int *, unsigned char *, unsigned char *, unsigned char *);

extern void ArgusSendFlowRecord (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char);

extern struct ArgusFlowStruct *ArgusNewFlow (struct ArgusModelerStruct *, struct ArgusSystemFlow *, struct ArgusHashStruct *, struct ArgusQueueStruct *);
extern struct ArgusFlowStruct *ArgusNewFragFlow (void);

extern void ArgusTallyStats (struct ArgusModelerStruct *, struct ArgusFlowStruct *);
extern void ArgusTallyTime (struct ArgusFlowStruct *, unsigned char);

extern unsigned short ArgusParseIPOptions (struct ArgusModelerStruct *, unsigned char *, int);

extern void setArgusIpTimeout (struct ArgusModelerStruct *model, int value);
extern void setArgusTcpTimeout (struct ArgusModelerStruct *model, int value);
extern void setArgusTcpFallowTimeout (struct ArgusModelerStruct *model, int value);
extern void setArgusIcmpTimeout (struct ArgusModelerStruct *model, int value);
extern void setArgusIgmpTimeout (struct ArgusModelerStruct *model, int value);
extern void setArgusFragTimeout (struct ArgusModelerStruct *model, int value);
extern void setArgusArpTimeout (struct ArgusModelerStruct *model, int value);
extern void setArgusOtherTimeout (struct ArgusModelerStruct *model, int value);

extern int getArgusHashTableSize (struct ArgusModelerStruct *model);

extern void setArgusSynchronize (struct ArgusModelerStruct *, int);

extern int getArgusKeystroke(struct ArgusModelerStruct *);
extern void setArgusKeystroke(struct ArgusModelerStruct *, int);
extern void setArgusKeystrokeVariable(struct ArgusModelerStruct *, char *);

extern int getArgusOSFingerPrinting (struct ArgusModelerStruct *);
extern void setArgusOSFingerPrinting (struct ArgusModelerStruct *, int);

extern void setArgusPacketCaptureProtocols(struct ArgusDumpStruct *, char *);
extern void setArgusControlPlaneProtocols(struct ArgusModelerStruct *, char *);

extern void setArgusEncapsCapture (struct ArgusModelerStruct *model, char *);
extern int getArgusEncapsCapture (struct ArgusModelerStruct *model);


extern int getArgusTunnelDiscovery(struct ArgusModelerStruct *);
extern void setArgusTunnelDiscovery(struct ArgusModelerStruct *, int);

extern int getArgusTrackDuplicates (struct ArgusModelerStruct *);
extern void setArgusTrackDuplicates (struct ArgusModelerStruct *, int);

extern void setArgusFlowKey(struct ArgusModelerStruct *, int);
extern void setArgusFlowType(struct ArgusModelerStruct *, int);

extern void setArgusCollector(struct ArgusModelerStruct *, int);

extern int getArgusAflag(struct ArgusModelerStruct *);
extern void setArgusAflag(struct ArgusModelerStruct *, int);
extern int getArgusTCPflag(struct ArgusModelerStruct *);
extern void setArgusTCPflag(struct ArgusModelerStruct *, int);
extern int getArgusHashflag(struct ArgusModelerStruct *);
extern void setArgusHashflag(struct ArgusModelerStruct *, int);
extern int getArgusCreationTime(struct ArgusModelerStruct *);
extern void setArgusCreationTime(struct ArgusModelerStruct *, int);
extern int getArgusmflag(struct ArgusModelerStruct *);
extern void setArgusmflag(struct ArgusModelerStruct *, int);
extern int getArgusUserDataLen(struct ArgusModelerStruct *);
extern void setArgusUserDataLen(struct ArgusModelerStruct *, int);
extern int getArgusControlMonitor(struct ArgusModelerStruct *);
extern void setArgusControlMonitor(struct ArgusModelerStruct *);

extern struct timeval ArgusQueueInterval;
extern struct timeval *getArgusQueueInterval(void);

extern struct timeval ArgusListenInterval;
extern struct timeval *getArgusListenInterval(void);

extern struct udt_control_handshake *ArgusThisUdtHshake;
extern int ArgusParseUDTHeader (struct ArgusModelerStruct *, struct udt_header *, unsigned int *);

extern int getArgusGenerateTime(struct ArgusModelerStruct *);
extern void setArgusGenerateTime(struct ArgusModelerStruct *, int);

extern int getArgusGeneratePacketSize(struct ArgusModelerStruct *);
extern void setArgusGeneratePacketSize(struct ArgusModelerStruct *, int);
extern int getArgusGeneratePacketSizeHisto(struct ArgusModelerStruct *);
extern void setArgusGeneratePacketSizeHisto(struct ArgusModelerStruct *, int);

extern void setArgusTimeReport(struct ArgusModelerStruct *, int);

extern int getArgusKeystroke(struct ArgusModelerStruct *);
extern void setArgusKeystroke(struct ArgusModelerStruct *, int);

extern int getArgusdflag(struct ArgusModelerStruct *);
extern struct timeval *getArgusFarReportInterval(struct ArgusModelerStruct *);

extern void setArgusdflag(struct ArgusModelerStruct *, int);
extern void setArgusFarReportInterval(struct ArgusModelerStruct *, char *);

extern void setArgusLink(struct ArgusModelerStruct *, unsigned int);
extern void ArgusModelerCleanUp (struct ArgusModelerStruct *);
extern void ArgusFlushStatusQueue(struct ArgusModelerStruct *);

extern struct ArgusSystemFlow *ArgusCreateFlow (struct ArgusModelerStruct *, void *, int);
extern struct ArgusSystemFlow *ArgusCreateArpFlow (struct ArgusModelerStruct *, struct ether_header *);
extern struct ArgusSystemFlow *ArgusCreatev4IPFlow (struct ArgusModelerStruct *, struct ip *);
extern struct ArgusSystemFlow *ArgusCreatev6IPFlow (struct ArgusModelerStruct *, struct ip *);
extern struct ArgusSystemFlow *ArgusCreateESPv6Flow (struct ArgusModelerStruct *, struct ip6_hdr *);
extern struct ArgusSystemFlow *ArgusCreateESPFlow (struct ArgusModelerStruct *, struct ip *);
extern struct ArgusSystemFlow *ArgusCreateLcpFlow (struct ArgusModelerStruct *, struct lcp_hdr *);
extern struct ArgusSystemFlow *ArgusCreateICMPv6Flow (struct ArgusModelerStruct *, struct icmp6_hdr *);
extern struct ArgusSystemFlow *ArgusCreateICMPFlow (struct ArgusModelerStruct *, struct ip *);
extern struct ArgusSystemFlow *ArgusCreateFRAGFlow (struct ArgusModelerStruct *, void *, unsigned short);
extern struct ArgusSystemFlow *ArgusCreateIsisFlow (struct ArgusModelerStruct *model, struct isis_common_header *header);
extern struct ArgusSystemFlow *ArgusCreateUDTFlow (struct ArgusModelerStruct *, struct udt_header *);
extern struct ArgusSystemFlow *ArgusCreate80211Flow (struct ArgusModelerStruct *model, void *ptr);


extern void ArgusUpdateBasicFlow (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char);

extern void *ArgusQueueManager(void *); 

extern struct ArgusFlowStruct *ArgusFindFlow (struct ArgusModelerStruct *, struct ArgusHashStruct *);
extern int ArgusCreateFlowKey (struct ArgusModelerStruct *, struct ArgusSystemFlow *, struct ArgusHashStruct *);

extern void ArgusICMPMappedFlowRecord (struct ArgusFlowStruct *, struct ArgusRecord *, unsigned char);

extern int ArgusFlowPacketDuplicate (struct ArgusModelerStruct *, struct ArgusFlowStruct *);

extern struct ArgusFlowStruct *ArgusUpdateState (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char, unsigned char);
extern struct ArgusFlowStruct *ArgusUpdateFlow (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char, unsigned char);
extern void ArgusUpdateAppState (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char);

extern void ArgusModelTransmit (void);

extern int ArgusUpdateTime (struct ArgusModelerStruct *);
extern void ArgusTimeOut(struct ArgusFlowStruct *);

extern int getArgusMajorVersion(struct ArgusModelerStruct *);
extern void setArgusMajorVersion(struct ArgusModelerStruct *, int);

extern int getArgusMinorVersion(struct ArgusModelerStruct *);
extern void setArgusMinorVersion(struct ArgusModelerStruct *, int);

extern int getArgusManReportInterval(struct ArgusModelerStruct *);
extern void setArgusManReportInterval(struct ArgusModelerStruct *, int);

extern int getArgusStatusReportInterval(struct ArgusModelerStruct *);
extern void setArgusStatusReportInterval(struct ArgusModelerStruct *, int);

extern int getArgusResponseStatus(struct ArgusModelerStruct *);
extern void setArgusResponseStatus(struct ArgusModelerStruct *, int value);

extern int getArgusHashTableSize (struct ArgusModelerStruct *model);
extern void setArgusHashTableSize (struct ArgusModelerStruct *model, int value);

extern int getArgusIPTimeout(struct ArgusModelerStruct *);
extern void setArgusIPTimeout(struct ArgusModelerStruct *, int);

extern int getArgusTCPTimeout(struct ArgusModelerStruct *);
extern void setArgusTCPTimeout(struct ArgusModelerStruct *, int);
extern int getArgusTCPFallowTimeout(struct ArgusModelerStruct *);
extern void setArgusTCPFallowTimeout(struct ArgusModelerStruct *, int);

extern int getArgusICMPTimeout(struct ArgusModelerStruct *);
extern void setArgusICMPTimeout(struct ArgusModelerStruct *, int);

extern int getArgusIGMPTimeout(struct ArgusModelerStruct *);
extern void setArgusIGMPTimeout(struct ArgusModelerStruct *, int);

extern int getArgusFRAGTimeout(struct ArgusModelerStruct *);
extern void setArgusFRAGTimeout(struct ArgusModelerStruct *, int);

extern unsigned int getArgusLocalNet(struct ArgusModelerStruct *);
extern void setArgusLocalNet(struct ArgusModelerStruct *, unsigned int);

extern unsigned int getArgusNetMask(struct ArgusModelerStruct *);
extern void setArgusNetMask(struct ArgusModelerStruct *, unsigned int);

extern void ArgusSystemTimeout (struct ArgusModelerStruct *);

extern struct ArgusRecord *ArgusGenerateRecord (struct ArgusModelerStruct *, struct ArgusRecordStruct *, unsigned char, struct ArgusRecord *);
extern struct ArgusRecordStruct *ArgusGenerateListRecord (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char);
extern struct ArgusRecordStruct *ArgusCopyRecordStruct (struct ArgusRecordStruct *);


#endif /* #if defined(ArgusModeler) else */

#endif /* #ifndef ArgusModeler_h */
