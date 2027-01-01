/*
 * Argus-5.0 Software. Argus files - Fragment processing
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
 * $Id: //depot/gargoyle/argus/argus/ArgusFrag.c#4 $
 * $DateTime: 2015/04/13 00:39:28 $
 * $Change: 2980 $
 */

#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif

#if !defined(ArgusFrag)
#define ArgusFrag
#endif

#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include <argus_compat.h>
#include <ArgusModeler.h>


struct ArgusSystemFlow *ArgusCreateFRAGFlow (struct ArgusModelerStruct *, void *, unsigned short);
int ArgusUpdateFRAGState (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char, unsigned short);
int ArgusUpdateParentFlow (struct ArgusModelerStruct *, struct ArgusFlowStruct *);

void ArgusZeroRecord (struct ArgusFlowStruct *);


struct ArgusSystemFlow *
ArgusCreateFRAGFlow (struct ArgusModelerStruct *model, void *ptr, unsigned short proto)
{
   struct ArgusSystemFlow *retn = NULL;

   switch (proto) {
      case ETHERTYPE_IP: {
         struct ip tipbuf, *tip = &tipbuf; 
         struct ip *ip = (struct ip *) ptr;

#ifdef _LITTLE_ENDIAN
         bzero(tip, sizeof(*tip));
         tip->ip_len = ntohs(ip->ip_len);
         tip->ip_id  = ntohs(ip->ip_id);
         tip->ip_off = ntohs(ip->ip_off);
         tip->ip_p   = ip->ip_p;
         tip->ip_src.s_addr =  ntohl(ip->ip_src.s_addr);
         tip->ip_dst.s_addr =  ntohl(ip->ip_dst.s_addr);
#else
         tip = ip;
#endif
         model->state &= ~ARGUS_DIRECTION;
         if (STRUCTCAPTURED(model, *ip)) {
            memset(model->ArgusThisFlow, 0, sizeof(*model->ArgusThisFlow));
            model->ArgusThisFlow->hdr.type = ARGUS_FLOW_DSR;
            model->ArgusThisFlow->hdr.subtype = ARGUS_FLOW_CLASSIC5TUPLE;
            model->ArgusThisFlow->hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV4 | ARGUS_FRAGMENT;
            model->ArgusThisFlow->hdr.argus_dsrvl8.len = 5;
            if (model->ArgusFlowType == ARGUS_BIDIRECTIONAL) {
               if (tip->ip_src.s_addr > tip->ip_dst.s_addr) {
                  model->state |= ARGUS_DIRECTION;
                  model->ArgusThisFlow->hdr.argus_dsrvl8.qual |= ARGUS_DIRECTION;
                  model->ArgusThisFlow->hdr.subtype     |= ARGUS_REVERSE;
               }
            }
 
            if (model->state & ARGUS_DIRECTION) {
               model->ArgusThisFlow->ip_flow.ip_src   = tip->ip_dst.s_addr;
               model->ArgusThisFlow->ip_flow.ip_dst   = tip->ip_src.s_addr;
            } else {
               model->ArgusThisFlow->frag_flow.ip_src = tip->ip_src.s_addr;
               model->ArgusThisFlow->frag_flow.ip_dst = tip->ip_dst.s_addr;
            }
            model->ArgusThisFlow->frag_flow.ip_p       = tip->ip_p;
            model->ArgusThisFlow->frag_flow.ip_id      = tip->ip_id;
            retn = model->ArgusThisFlow;
         }
         break;
      }

      case ETHERTYPE_IPV6: {
         struct ip6_frag *frag = model->ArgusThisIpv6Frag;
         const struct ip6_hdr *ip = ptr;
         const void *src = &ip->ip6_src, *dst = &ip->ip6_dst;
         model->state &= ~ARGUS_DIRECTION;
         if (frag && STRUCTCAPTURED(model, *frag)) {
            retn = model->ArgusThisFlow;
            memset(retn, 0, sizeof(*retn));
            retn->hdr.type = ARGUS_FLOW_DSR;
            retn->hdr.subtype = ARGUS_FLOW_CLASSIC5TUPLE;
            retn->hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV6 | ARGUS_FRAGMENT;
            retn->hdr.argus_dsrvl8.len = 11;
            if (model->ArgusFlowType == ARGUS_BIDIRECTIONAL && memcmp(src, dst, sizeof(ip->ip6_src)) > 0) {
               src = &ip->ip6_dst;
               dst = &ip->ip6_src;
               retn->hdr.argus_dsrvl8.qual |= ARGUS_DIRECTION;
               retn->hdr.subtype |= ARGUS_REVERSE;
               model->state |= ARGUS_DIRECTION;
            }
            memcpy(retn->fragv6_flow.ip_src, src, sizeof(ip->ip6_src));
            memcpy(retn->fragv6_flow.ip_dst, dst, sizeof(ip->ip6_dst));
            retn->fragv6_flow.ip_p = frag->ip6f_nxt;
            retn->fragv6_flow.ip_id = ntohl(frag->ip6f_ident);
         }
         break;
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (6, "ArgusCreateFRAGFlow(0x%x, 0x%x, %d)", model, ptr, proto);
#endif 

   return (retn);
}

/* Private capture window in IP-payload coordinates. The bitmap describes
 * bytes actually captured; the existing range list describes bytes on wire. */
#define FRAG_PAGE_BYTES 512
struct ArgusFragmentPage {
   unsigned char present[FRAG_PAGE_BYTES / 8];
   unsigned char bytes[];
};

struct ArgusFragmentCapture {
   unsigned int pages, limit, next;
   int parent_index;
   struct ArgusFragmentPage *page[];
};

void
ArgusFreeFragmentCapture(struct ArgusFlowStruct *flow)
{
   struct ArgusFragmentCapture *capture = flow->frag_capture;
   if (capture) {
      for (unsigned int i = 0; i < capture->pages; i++)
         if (capture->page[i])
            ArgusFree(capture->page[i]);
      ArgusFree(capture);
      flow->frag_capture = NULL;
   }
}

static struct ArgusFragmentCapture *
ArgusFragmentCaptureWindow(struct ArgusFlowStruct *flow, unsigned int limit)
{
   struct ArgusFragmentCapture *capture = flow->frag_capture;
   if (!capture && limit) {
      if (limit > UINT16_MAX)
         limit = UINT16_MAX;
      unsigned int pages = (limit + FRAG_PAGE_BYTES - 1) / FRAG_PAGE_BYTES;
      capture = ArgusCalloc(1, sizeof(*capture) + pages * sizeof(*capture->page));
      if (capture) {
         capture->pages = pages;
         capture->limit = limit;
         flow->frag_capture = capture;
      }
   }
   return capture;
}

static void
ArgusSaveFragmentBytes(struct ArgusFragmentCapture *capture, unsigned int offset,
                       const unsigned char *data, int length)
{
   if (!capture || length <= 0 || offset >= capture->limit)
      return;
   unsigned int count = length;
   if (count > capture->limit - offset)
      count = capture->limit - offset;
   while (count) {
      unsigned int i = offset / FRAG_PAGE_BYTES, pos = offset % FRAG_PAGE_BYTES;
      unsigned int size = capture->limit - i * FRAG_PAGE_BYTES;
      if (size > FRAG_PAGE_BYTES)
         size = FRAG_PAGE_BYTES;
      struct ArgusFragmentPage *page = capture->page[i];
      if (!page) {
         /* A single late fragment need not allocate the intervening holes. */
         page = ArgusCalloc(1, sizeof(*page) + size);
         if (!page)
            return;
         capture->page[i] = page;
      }
      unsigned int n = size - pos;
      if (n > count)
         n = count;
      memcpy(page->bytes + pos, data, n);
      for (unsigned int bit = pos; bit < pos + n; bit++)
         page->present[bit / 8] |= 1U << (bit % 8);
      data += n;
      offset += n;
      count -= n;
   }
}

static void
ArgusCaptureLaterIPv4Fragment(struct ArgusModelerStruct *model, struct ArgusFlowStruct *flow,
                              const struct ip *ip, unsigned int offset)
{
   struct ArgusFlowStruct *parent = flow->canon.net.net_union.frag.parent;
   unsigned int userlen = parent ? parent->userlen : flow->userlen;
   int count = ArgusAvailableBytes(model, model->ArgusThisUpHdr);
   /* Without fragment zero there are no ports for control-plane selection,
    * or an application cursor (e.g. a variable-length RTP header). Pages
    * are allocated only for observed bytes, within a single IPv4 datagram. */
   if (!parent && model->ArgusControlMonitor && model->cps && (ip->ip_p == IPPROTO_TCP || ip->ip_p == IPPROTO_UDP))
      userlen = ARGUS_MAXSNAPLEN;
   if (count > 0 && userlen) {
      unsigned int limit = UINT16_MAX;
      if (ip->ip_p == IPPROTO_TCP)
         limit = userlen + 60; /* maximum TCP header length */
      if (offset < limit)
         ArgusSaveFragmentBytes(ArgusFragmentCaptureWindow(flow, limit), offset, model->ArgusThisUpHdr, count);
   }
}

void
ArgusCaptureFirstIPv4Fragment(struct ArgusModelerStruct *model, struct ArgusFlowStruct *parent,
                              struct ArgusFlowStruct *flow, const struct ip *ip, int index)
{
   const unsigned char *payload = (const unsigned char *)ip + ip->ip_hl * 4;
   unsigned char *app = model->ArgusThisUpHdr;
   if (model->ArgusThisIpHdr != ip || app < payload || app > model->ArgusThisSnapEnd)
      return;
   unsigned int start = app - payload;
   unsigned int limit = start + parent->userlen;
   if (ip->ip_p == IPPROTO_TCP && start < sizeof(struct tcphdr))
      return;
   if (ip->ip_p == IPPROTO_UDP) {
      if (start < sizeof(struct udphdr))
         return;
      unsigned int udp_length = ntohs(((const struct udphdr *)payload)->uh_ulen);
      if (limit > udp_length)
         limit = udp_length;
   }
   int count = ArgusAvailableBytes(model, app);
   struct ArgusFragmentCapture *capture = flow ? ArgusFragmentCaptureWindow(flow, limit) : NULL;
   if (!capture) {
      ArgusAppendUserData(parent, index, app, count, ARGUS_STATUS);
      return;
   }
   if (!capture->parent_index) {
      capture->parent_index = index;
      capture->next = start;
      if (capture->limit > limit)
         capture->limit = limit;
   }
   /* Preserve normal first-packet capture, including its place relative to
    * other datagrams. A second copy can supply a previously truncated tail. */
   unsigned int end = start + count;
   if (end > capture->limit)
      end = capture->limit;
   if (start <= capture->next && capture->next < end) {
      ArgusAppendUserData(parent, index, app + (capture->next - start), end - capture->next, ARGUS_STATUS);
      capture->next = end;
   }
}

static void
ArgusMergeFragmentObservation(struct ArgusFlowStruct *flow, struct ArgusFlowStruct *parent)
{
   struct ArgusFragmentCapture *capture = flow->frag_capture;
   struct ArgusIPAttrStruct *attr = &flow->canon.attr;
   unsigned char flags = attr->hdr.argus_dsrvl8.qual & (ARGUS_IPATTR_FRAG_INVALID | ARGUS_IPATTR_FRAG_OVERLAP);
   if (flags) {
      if (parent->status & ARGUS_RECORD_WRITTEN)
         ArgusZeroRecord(parent);
      parent->canon.attr.hdr.argus_dsrvl8.qual |= flags;
      if (flags & ARGUS_IPATTR_FRAG_INVALID)
         parent->canon.attr.invalid_fragment = attr->invalid_fragment;
      attr->hdr.argus_dsrvl8.qual &= ~flags;
   }
   while (capture && capture->parent_index && capture->next < capture->limit) {
      struct ArgusFragmentPage *page = capture->page[capture->next / FRAG_PAGE_BYTES];
      unsigned int pos = capture->next % FRAG_PAGE_BYTES, n = 0;
      if (!page)
         break;
      while (pos + n < FRAG_PAGE_BYTES && capture->next + n < capture->limit &&
             (page->present[(pos + n) / 8] & (1U << ((pos + n) % 8))))
         n++;
      if (!n)
         break;
      if (parent->status & ARGUS_RECORD_WRITTEN)
         ArgusZeroRecord(parent);
      ArgusAppendUserData(parent, capture->parent_index, page->bytes + pos, n, ARGUS_STATUS);
      capture->next += n;
   }
}

int
ArgusUpdateFRAGState (struct ArgusModelerStruct *model, struct ArgusFlowStruct *flowstr, unsigned char state, unsigned short proto)
{
   int retn = 0, up_p = 0;
   struct ArgusNetworkStruct *net = NULL;
   struct ArgusFragObject *frag = NULL;

   struct ArgusFragOffsetStruct *fragOffset = NULL;
   struct ArgusFragOffsetStruct *thisFragOffset = NULL;
   struct ArgusFragOffsetStruct *prvfragOffset = NULL;
   struct ArgusFragOffsetStruct *nxtfragOffset = NULL;

   int offset, length = model->ArgusThisFragmentLength, end, newbytes = 1, found = 0;
   unsigned int id;
   int last;
   int overlap = 0;

/* so the trick is to deal with out of order and missing fragments */
/* so lets figure out if this is the next chunk and get out fast if it is */

   switch (proto) {
      case ETHERTYPE_IP: {
         struct ip *ip = (struct ip *)model->ArgusThisIpHdr;

         up_p = ip->ip_p;
         offset = (ntohs(ip->ip_off) & 0x1fff) << 3;
         id = ntohs(ip->ip_id);
         last = !(ntohs(ip->ip_off) & IP_MF);
         break;
      }

      case ETHERTYPE_IPV6: {
         struct ip6_frag *tfrag = model->ArgusThisIpv6Frag;
         up_p = tfrag->ip6f_nxt;
         offset = ntohs(tfrag->ip6f_offlg & IP6F_OFF_MASK);
         id = ntohl(tfrag->ip6f_ident);
         last = !(tfrag->ip6f_offlg & IP6F_MORE_FRAG);
         break;
      }
      default: return 0;
   }
   if (length < 0 || length > UINT16_MAX - offset) return 0;
   end = offset + length;

   if ((net = (struct ArgusNetworkStruct *) flowstr->dsrs[ARGUS_FRAG_INDEX]) != NULL) {
      /* ARGUS_FRAG_INDEX and ARGUS_NETWORK_INDEX share the same dsrs[] slot/union
       * (net_union), so this slot may currently hold a *different* network-object
       * type's data (e.g. a TCP ArgusTCPObject, with its own totally different layout
       * and pointer fields) left over from earlier processing of this flow. Previously
       * this re-initialization was gated on "state == ARGUS_START", which left the
       * mismatch unrepaired for any other state value -- the code below would then
       * walk frag->offsets.nxt as if it were a valid linked list, when it's actually
       * uninitialized/foreign union bytes, causing a SEGV (confirmed via fuzzing +
       * persistent-mode replay). The subtype mismatch itself, not the caller's flow
       * state, is what determines whether re-initialization is needed here. */

      if (net->hdr.subtype == ARGUS_NETWORK_SUBTYPE_FRAG) {
         frag = &net->net_union.frag;
         frag->frag_id = id;
         frag->fragnum++;
         if (offset < frag->offsets.start)
            net->hdr.argus_dsrvl8.qual |= ARGUS_FRAG_OUT_OF_ORDER;
         if (proto == ETHERTYPE_IP) {
            struct ip *ip = model->ArgusThisIpHdr;
            struct ArgusFlowStruct *parent = frag->parent;
            if (parent && (parent->status & ARGUS_RECORD_WRITTEN) && flowstr->qhdr.queue == &parent->frag) {
               /* A child hit is activity on the parent too. Schedule a new
                * report even if no further transport packet hits its key. */
               ArgusZeroRecord(parent);
               if (parent->qhdr.queue && parent->qhdr.queue != model->ArgusStatusQueue) {
                  ArgusRemoveFromQueue(parent->qhdr.queue, &parent->qhdr, ARGUS_LOCK);
                  ArgusPushQueue(model->ArgusStatusQueue, &parent->qhdr, ARGUS_LOCK);
               }
            }
            if (!length) {
               /* The packet was counted. Keep its identity, but it supplies
                * neither payload coverage nor a terminal datagram length. */
               flowstr->canon.attr.hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_FRAG_INVALID;
               flowstr->canon.attr.invalid_fragment = (uint32_t)ntohs(ip->ip_id) << 16 | ntohs(ip->ip_off);
               return 0;
            }
            if (offset)
               ArgusCaptureLaterIPv4Fragment(model, flowstr, ip, offset);
         }
         frag->totbytes += length;
         if (last) frag->totlen = end;

/* is this the first fragment chunk seen ?*/
         if (!(frag->offsets.end)) {
            frag->offsets.start = offset;
            frag->offsets.end   = end;
            found = 1;
         
         } else {
/* if not lets see if we've seen this data before */

            fragOffset = &frag->offsets;

            while ((fragOffset != NULL) && !(found)) {
/* this frag is past this frag chunk, so continue */
               if (offset > fragOffset->end) {
                  prvfragOffset = fragOffset;
                  fragOffset = fragOffset->nxt;

               } else

/* if frag is contiguous with previously frag, then update end */
               if (offset == fragOffset->end) {
/* check that we don't overlap next frag, prediction is that there is no nxt frag */
                  if ((nxtfragOffset = fragOffset->nxt) == NULL) {
                     fragOffset->end = end;
                     found = 1;
                  } else {
/* this frag connects the two frags so account and remove nxt chunk */
                     if (end == nxtfragOffset->start) {
                        fragOffset->nxt = nxtfragOffset->nxt;
                        fragOffset->end = nxtfragOffset->end;
                        free(nxtfragOffset);
                        found = 1;
                     } else
/* this frag ends before the next chunk, i.e. we missed several frags  */
                     if (end < nxtfragOffset->start) {
                        fragOffset->end = end;
                        found = 1;
                     } else {
/* this frag overlaps, so chop this frag, set overlap, and then continue */
                        offset = nxtfragOffset->start;
                        fragOffset->end = nxtfragOffset->start;
                        overlap = 1;
                        prvfragOffset = fragOffset;
                        fragOffset = nxtfragOffset;
                     }
                  }

               } else
/* so this offset is before or in this chunk, so check if this is before or previous */
               if (offset < fragOffset->start) {
                  if (end == fragOffset->start) {
                     fragOffset->start = offset;
                     found = 1;
                  } else {
                     if (end < fragOffset->start) {
                        fragOffset = NULL;
                     } else {
/* so end is in or past this frag, if past, then remove the smaller frag in list and start over */
                        if (end > fragOffset->end) {
                           overlap = 1;
                           frag->bytes -= (fragOffset->end - fragOffset->start);
/* if there is a nxt fragment, replace the overlaping frag (fragOffset) with it */
                           if (fragOffset->nxt != NULL) {
                              if (prvfragOffset != NULL) {
                                 prvfragOffset->nxt = fragOffset->nxt;
                              } else {
                                 bcopy((char *) fragOffset->nxt , (char *)&frag->offsets, sizeof(frag->offsets));
                              }
/* else just update the prv fragments pointer to toss this one */
                           } else {
                              if (prvfragOffset != NULL) {
                                 prvfragOffset->nxt = NULL;
                              } else {
/* else we're the first chunk just update this chunk */
                                 fragOffset->start = offset;
                                 fragOffset->end   = end;
                                 found = 1;
                              }
                           }
                           if (fragOffset != &frag->offsets)
                              free(fragOffset);
                           prvfragOffset = NULL;
                           fragOffset = &frag->offsets;
                        } else {
/* so (end < fragOffset->end), overlap but account for previous missing chunk */
                           overlap = 1;
                           end = fragOffset->start;
                           fragOffset->start = offset;
                           found = 1;
                        }
                     }
                  }

               } else
/* if frag is coincidental with this frag, then retransmission or overlap */
               if (offset >= fragOffset->start) {
                  if (end <= fragOffset->end) {
                     if ((offset == fragOffset->start) && (end == fragOffset->end))
                        flowstr->canon.net.hdr.argus_dsrvl8.qual |= ARGUS_SRC_PKTS_RETRANS;
                     else
                        overlap = 1;
                     newbytes = 0;
                     found = 1;
                  } else {
/* this end extends beyond this frag, so clip and continue */
                     overlap = 1;
/* if we do, chop this frag, set overlap, and then continue */
                     if ((fragOffset->nxt != NULL) && (fragOffset->nxt->start < end)) {
                           offset = fragOffset->nxt->start;
                           fragOffset->end = fragOffset->nxt->start;
                     } else 
                           offset = fragOffset->end;

                     prvfragOffset = fragOffset;
                     fragOffset = fragOffset->nxt;
                  }
               }
            }

            if (overlap) {
               net->hdr.argus_dsrvl8.qual |= ARGUS_FRAGOVERLAP;
               if (proto == ETHERTYPE_IP)
                  flowstr->canon.attr.hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_FRAG_OVERLAP;
            }
            if (flowstr->canon.net.hdr.argus_dsrvl8.qual & ARGUS_FRAGOVERLAP)
/* first check the TCP header overlap condition */
               if ((up_p == IPPROTO_TCP) && ((offset > 0) && (offset < 2)))
                  flowstr->canon.net.hdr.argus_dsrvl8.qual |= ARGUS_TCPFRAGOFFSETERROR;
         }

/* if its new data update byte counters */
         if (newbytes)
            frag->bytes += end - offset;

         frag->currlen = frag->bytes > UINT16_MAX ? UINT16_MAX : frag->bytes;
         if (length > frag->maxfraglen)
            frag->maxfraglen = length;
         
         /* so if we've seen the first fragment we can know how many bytes to expect */
         if (frag->totlen) {
            /* so if we've seen all the bytes */
            if (frag->totlen == frag->bytes) {
               if (!(ArgusUpdateParentFlow (model, flowstr)))
                  ArgusSendFlowRecord(model, flowstr, ARGUS_STOP);

               /* don't try to deallocate the non-malloc first chunk */
               if ((fragOffset = frag->offsets.nxt) != NULL) {
                  struct ArgusFragOffsetStruct *toffset = fragOffset->nxt;
                  do { 
                     toffset = fragOffset->nxt;
                     free(fragOffset);
                     fragOffset = toffset;
                  } while (fragOffset);
               }
               memset(&frag->offsets, 0, sizeof(frag->offsets));
               retn = 1;

            } else {
/* we could wait, thinking we'll get some fragments out of order
         may just want to finish up here with reported packet loss ?
         the option is to wait for the timeout */

            }

         } else {
            /* test if we need add this chunk */
            if (!found) {
               /* test if we've used the base frag offset */
               if (fragOffset || prvfragOffset) {
                  /* yes so we're going to add a new chunk */

                  if (fragOffset == NULL)
                     fragOffset = prvfragOffset;

                  if ((thisFragOffset = (struct ArgusFragOffsetStruct *) malloc(sizeof(*thisFragOffset))) != NULL) {

                     thisFragOffset->nxt   = NULL;
                     thisFragOffset->start = offset;
                     thisFragOffset->end   = end;

                     /* so does this go as the next chunk or the first chunk */
                     /* the idea is that fragOffset is the pointer to the new previous chunk */
                     /* so add it as its nxt pointer */
                     if (fragOffset->nxt == NULL)
                        fragOffset->nxt = thisFragOffset;
                     else {
                        if ((fragOffset = &frag->offsets) != NULL) {
                           while (fragOffset->nxt != NULL)
                              fragOffset = fragOffset->nxt;

                           fragOffset->nxt = thisFragOffset;

                        }
                     }
                  }

               } else {
               }
            }
         }
      } else {
#ifdef ARGUSDEBUG
         ArgusDebug (4, "ArgusUpdateFRAGState (0x%x, %d) not a  frag struct\n", flowstr, state);
#endif 
      }

   } else {
#ifdef ARGUSDEBUG
      ArgusDebug (4, "ArgusUpdateFRAGState (0x%x, %d) no frag struct\n", flowstr, state);
#endif 
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusUpdateFRAGState(0x%x, 0x%x, %d) returns %d\n", model, flowstr, state, retn);
#endif 

   return (retn);
}


int
ArgusUpdateParentFlow (struct ArgusModelerStruct *model, struct ArgusFlowStruct *flowstr)
{
   struct ArgusNetworkStruct *net = NULL;
   struct ArgusFragObject *frag = NULL;
   struct ArgusFlowStruct *parent;
   int retn = 0;

   net = (struct ArgusNetworkStruct *)flowstr->dsrs[ARGUS_FRAG_INDEX];
   if (net && net->hdr.subtype == ARGUS_NETWORK_SUBTYPE_FRAG) {
      frag = &net->net_union.frag;
      parent = frag->parent;
      if (!parent || flowstr->qhdr.queue != &parent->frag)
         return 0;
      ArgusMergeFragmentObservation(flowstr, parent);

      if (flowstr->canon.metric.src.pkts || flowstr->canon.metric.dst.pkts) {
         struct ArgusTimeObject *ftime = NULL, *ptime = NULL;
         struct ArgusSystemFlow *flow = NULL;
         struct ArgusMetricStruct *metrics = NULL;

         if (parent->status & ARGUS_RECORD_WRITTEN)
            ArgusZeroRecord(parent);

         flow = (struct ArgusSystemFlow *)parent->dsrs[ARGUS_FLOW_INDEX];
         metrics = (struct ArgusMetricStruct *) parent->dsrs[ARGUS_METRIC_INDEX];

#define ARGUS_TYPES  (ARGUS_TYPE_IPV4 | ARGUS_TYPE_IPV6 | ARGUS_TYPE_ARP | ARGUS_TYPE_ETHER)

         if (flow && metrics) {
            switch (flow->hdr.argus_dsrvl8.qual & ARGUS_TYPES) {
               case ARGUS_TYPE_IPV4: 
               case ARGUS_TYPE_IPV6:  {
                  struct ArgusIPAttrStruct *attr = (struct ArgusIPAttrStruct *) parent->dsrs[ARGUS_IPATTR_INDEX];

                  if ((parent->state & ARGUS_DIRECTION) != (flowstr->state & ARGUS_DIRECTION)) {
                     if (flowstr->canon.metric.src.pkts) {
                        metrics->dst.pkts     += flowstr->canon.metric.src.pkts;
                        metrics->dst.bytes    += flowstr->canon.metric.src.bytes;
                        metrics->dst.appbytes += flowstr->canon.metric.src.bytes;
                     
                        flowstr->canon.metric.src.pkts = 0;
                        flowstr->canon.metric.src.bytes = 0;
                     } else {
                        metrics->src.pkts     += flowstr->canon.metric.dst.pkts;
                        metrics->src.bytes    += flowstr->canon.metric.dst.bytes;
                        metrics->src.appbytes += flowstr->canon.metric.dst.bytes;
                     
                        flowstr->canon.metric.dst.pkts = 0;
                        flowstr->canon.metric.dst.bytes = 0;
                     }

                     if (attr != NULL)
                        attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_DST_FRAGMENTS;

                  } else {
                     if (flowstr->canon.metric.src.pkts) {
                        metrics->src.pkts     += flowstr->canon.metric.src.pkts;
                        metrics->src.bytes    += flowstr->canon.metric.src.bytes;
                        metrics->src.appbytes += flowstr->canon.metric.src.bytes;
                        flowstr->canon.metric.src.pkts = 0;
                        flowstr->canon.metric.src.bytes = 0;
                     } else {
                        metrics->dst.pkts     += flowstr->canon.metric.dst.pkts;
                        metrics->dst.bytes    += flowstr->canon.metric.dst.bytes;
                        metrics->dst.appbytes += flowstr->canon.metric.dst.bytes;
                        flowstr->canon.metric.dst.pkts = 0;
                        flowstr->canon.metric.dst.bytes = 0;
                     }

                     if (attr != NULL)
                        attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_SRC_FRAGMENTS;
                  }
                  if (flowstr->locality)
                     ArgusMergeFragmentLocality(parent, flowstr);
                  break;
               }
            }
         }

         ftime = (struct ArgusTimeObject *) flowstr->dsrs[ARGUS_TIME_INDEX];
         ptime = (struct ArgusTimeObject *)  parent->dsrs[ARGUS_TIME_INDEX];

         if (ftime && ptime) {
            struct ArgusTimeStruct *pstime;

            if ((parent->state & ARGUS_DIRECTION) != (flowstr->state & ARGUS_DIRECTION)) {
               pstime = &ptime->dst;
            } else {
               pstime = &ptime->src;
            }

            if (ptime->hdr.subtype == ARGUS_TIME_ABSOLUTE_TIMESTAMP) {
               ptime->hdr.subtype           = ARGUS_TIME_ABSOLUTE_RANGE;
#if defined(ARGUS_NANOSECONDS)
               ptime->hdr.argus_dsrvl8.qual  = ARGUS_TYPE_UTC_NANOSECONDS;
#else
               ptime->hdr.argus_dsrvl8.qual  = ARGUS_TYPE_UTC_MICROSECONDS;
#endif
               ptime->hdr.argus_dsrvl8.len  = 5;
               if ((pstime->start.tv_sec  > ftime->src.start.tv_sec) ||
                  ((pstime->start.tv_sec == ftime->src.start.tv_sec) &&
                   (pstime->start.tv_usec > ftime->src.start.tv_usec))) {
                  pstime->start = ftime->src.start;
               }
               pstime->end = ftime->src.end;

            } else {
               if ((pstime->end.tv_sec  < ftime->src.end.tv_sec) ||
                  ((pstime->end.tv_sec == ftime->src.end.tv_sec) &&
                   (pstime->end.tv_usec < ftime->src.end.tv_usec))) {
                  pstime->end = ftime->src.end;
               }
            }
            parent->dsrindex |= 1 << ARGUS_TIME_INDEX;
         }
      }
      retn = 1;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (7, "ArgusUpdateParentFlow(0x%x) returning 0x%x\n", flowstr, retn);
#endif 

   return (retn);
}
