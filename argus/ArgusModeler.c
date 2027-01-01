/*
 * Argus-5.0 Software.  Argus files - Modeler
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
 * $Id: //depot/gargoyle/argus/argus/ArgusModeler.c#19 $
 * $DateTime: 2016/10/04 10:36:36 $
 * $Change: 3213 $
 */


#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif


#if !defined(ArgusModeler)
#define ArgusModeler
#endif

#include "ArgusTimeDiff.h"

#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
#include <errno.h>
#include <ctype.h>
#include <time.h>

#include <argus.h>
#include <ArgusNetflow.h>

#include <argus/bootp.h>
#include <signal.h>

#include <sched.h>
#include <errno.h>
#include <math.h>
#include <float.h>
#include <limits.h>

#include <netdb.h>
#include <net/ppp.h>

#include <netinet/tcp.h>
#include <netinet/tcp_fsm.h>
#include <argus/extract.h>

#include <argus_ethertype.h>
#include "ArgusGetTimeOfDay.h"

extern atomic_int ArgusShutDownFlag;
extern int ArgusDeDup;

extern struct ArgusHashTable *ArgusNewHashTable (size_t, int);
extern int ArgusUpdateParentFlow (struct ArgusModelerStruct *, struct ArgusFlowStruct *);
extern int ArgusControlPlaneProtocol (struct ArgusModelerStruct *, struct ArgusFlowStruct *);

int ArgusProcessPacket (struct ArgusSourceStruct *, char *, int, struct timeval *, int);
unsigned short ArgusProcessUdpHdr (struct ArgusModelerStruct *, struct ip *, int);
unsigned short ArgusProcessTtpHdr (struct ArgusModelerStruct *, struct ip *, int);
int ArgusProcessGreHdr (struct ArgusModelerStruct *, struct ip *, int);
int ArgusProcessPPPHdr (struct ArgusModelerStruct *, char *, int);

extern void ArgusTCPKeystroke (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char *);

void *ArgusCreateIPv4Flow (struct ArgusModelerStruct *, struct ip *);
void *ArgusCreateIPv6Flow (struct ArgusModelerStruct *, struct ip6_hdr *);

static int
ArgusCheckTimeout(const struct ArgusModelerStruct * const model,
                  const struct timeval * const ts1,
                  const struct timeval * const ts2,
                  const struct timeval * const timeout)
{
   long long diff, tdiff;
   int retn;

#ifdef ARGUSDEBUG
   diff = 0;
   tdiff = 0;
#endif

   if (timeout->tv_sec < 0)  // if timeout is set to less that zero, then we never timeout.
      retn = 0;
   else {
      if ((timeout->tv_sec > 0) || (timeout->tv_usec > 0)) {
         diff  = ArgusTimeDiff (ts1, ts2);
#if defined(ARGUS_NANOSECONDS)
         tdiff = (timeout->tv_sec * 1000000000LL + timeout->tv_usec);
#else
         tdiff = (timeout->tv_sec * 1000000LL + timeout->tv_usec);
#endif

         if (diff >= tdiff)
            retn = 1;
         else
            retn = 0;
      } else
         retn = 1;
   }

#ifdef ARGUSDEBUG
#if defined(ARGUS_NANOSECONDS)
   ArgusDebug (11, "ArgusCheckTimeout (%p, %d.%09d, %d.%09d) diff %f returning %d\n", model, ts1->tv_sec, ts1->tv_usec,
                      timeout->tv_sec, timeout->tv_usec, (diff / 1000000000.0), retn);
#else
   ArgusDebug (11, "ArgusCheckTimeout (%p, %d.%06d, %d.%06d) diff %f returning %d\n", model, ts1->tv_sec, ts1->tv_usec,
                      timeout->tv_sec, timeout->tv_usec, (diff / 1000000.0), retn);
#endif
#endif

   return (retn);
}


struct ArgusModelerStruct *
ArgusCloneModeler(struct ArgusModelerStruct *src)
{
   struct ArgusModelerStruct *retn;

   if ((retn = (struct ArgusModelerStruct *) ArgusCalloc (1, sizeof (struct ArgusModelerStruct))) == NULL)
      ArgusLog (LOG_ERR, "ArgusCloneModeler () ArgusCalloc error %s\n", strerror(errno));

   bcopy((char *)src, (char *)retn, sizeof(*src));

   retn->status |= ARGUS_MODELER_CLONE;

   retn->ArgusSrc           = NULL;
   retn->ArgusHashTable     = NULL;
   retn->hstruct            = NULL;
   retn->ArgusStatusQueue   = NULL;
   retn->ArgusCiscoTemplateQueue = NULL;
   retn->ArgusCiscoSenderDenials = retn->ArgusCiscoPoolDenials = 0;
   retn->ArgusTimeOutQueues = NULL;
   retn->ArgusThisFlow      = NULL;
   retn->ArgusOutputList    = NULL;

   bzero (retn->ArgusTimeOutQueue, sizeof(retn->ArgusTimeOutQueue));

#if defined(ARGUS_THREADS)
   pthread_mutex_init(&retn->lock, NULL);
#endif

   return (retn);
}


/* Seed the root model before chroot, privilege changes and capture threads.
 * ArgusCloneModeler copies both keyed hash states, including for sFlow exporters. */
static void
ArgusSeedFlowHash(struct ArgusModelerStruct *model)
{
   uint64_t secret[4];
   unsigned char *key = (unsigned char *)secret;
   size_t remaining = sizeof(secret);
   int fd;

   do {
      fd = open("/dev/urandom", O_RDONLY);
   } while (fd < 0 && errno == EINTR);
   if (fd < 0)
      ArgusLog(LOG_ERR, "cannot open /dev/urandom for the flow hash key: %s", strerror(errno));
   while (remaining > 0) {
      ssize_t n = read(fd, key, remaining);
      if (n < 0 && errno == EINTR)
         continue;
      if (n <= 0)
         ArgusLog(LOG_ERR, "cannot read the flow hash key: %s", n == 0 ? "unexpected EOF" : strerror(errno));
      key += n;
      remaining -= n;
   }
   close(fd);
   ArgusInitFlowHash(model, secret);
}

struct ArgusModelerStruct *
ArgusNewModeler()
{
   struct ArgusModelerStruct *retn = NULL;

   if ((retn = (struct ArgusModelerStruct *) ArgusCalloc (1, sizeof (struct ArgusModelerStruct))) == NULL)
      ArgusLog (LOG_ERR, "ArgusNewModeler () ArgusCalloc error %s\n", strerror(errno));

   retn->ArgusHashTableSize = ARGUS_HASHTABLESIZE;
   retn->ArgusCiscoSenderLimit = ARGUS_DEFAULT_CISCO_SENDER_LIMIT;
   retn->ArgusCiscoExpansion = ARGUS_DEFAULT_CISCO_EXPANSION;
   retn->ArgusCiscoQueueBytes = ARGUS_DEFAULT_CISCO_QUEUE_BYTES;
   ArgusSeedFlowHash(retn);
   setArgusFlowKey (retn, ARGUS_FLOW_KEY_CLASSIC5TUPLE);
   setArgusFlowType (retn, ARGUS_BIDIRECTIONAL);
   setArgusCreationTime (retn, 1);

#ifdef ARGUSDEBUG
   ArgusDebug (1, "ArgusNewModeler() returning %p\n", retn);
#endif 

   return (retn);
}



void *ArgusQueueManager(void *);

void
ArgusInitModeler(struct ArgusModelerStruct *model)
{
   struct timeval *tvp = NULL;
#if defined(ARGUS_HASH_DEBUG)
   int debug = ARGUSHASHTABLETRACK;
#else
   int debug = 0;
#endif

   bzero (model->ArgusTimeOutQueue, sizeof(model->ArgusTimeOutQueue));
   model->ArgusInProtocol = 1;
   model->ArgusMajorVersion = VERSION_MAJOR;
   model->ArgusMinorVersion = VERSION_MINOR;
   model->ArgusSnapLen = ARGUS_MINSNAPLEN;
   model->ArgusReplayStartNs = 0;

   ArgusGetTimeOfDay(model->ArgusSrc, &model->ArgusGlobalTime);

   model->ArgusUpdateInterval.tv_usec = ARGUS_FRACTION_TIME / 2;
   model->ival = model->ArgusUpdateInterval.tv_sec * (long long)ARGUS_FRACTION_TIME +
                 model->ArgusUpdateInterval.tv_usec;
   ArgusModel->ArgusGlobalTime = model->ArgusGlobalTime;

   int buckets = model->ArgusHashTableSize;
   if ((model->ArgusSrc->trans.hdr.subtype & ARGUS_SFLOW_SUBAGENT) && buckets > ARGUS_SFLOW_MAX_BUCKETS)
      buckets = ARGUS_SFLOW_MAX_BUCKETS;
   if ((model->ArgusHashTable = ArgusNewHashTable(buckets, debug)) == NULL)
      ArgusLog(LOG_ERR, "%s () ArgusNewHashTable error %s\n",
               __func__, strerror(errno));

   if ((model->hstruct = (struct ArgusHashStruct *) ArgusCalloc (1, sizeof (struct ArgusHashStruct))) == NULL)
      ArgusLog(LOG_ERR, "%s () ArgusCalloc error %s\n", __func__,
               strerror(errno));

   if ((model->ArgusStatusQueue = ArgusNewQueue()) == NULL)
      ArgusLog(LOG_ERR, "%s () ArgusNewQueue error %s\n", __func__,
               strerror(errno));

   if (ArgusInterfaceMarEnabled() && !model->ArgusSrc->ArgusReadingOffLine)
      model->ArgusStatusQueue->report_clock = &model->ArgusGlobalTime;

   if ((model->ArgusTimeOutQueues = ArgusNewQueue()) == NULL)
      ArgusLog(LOG_ERR, "%s () ArgusNewQueue error %s\n", __func__,
               strerror(errno));

/* align the ArgusThisFlow buffer */

   if ((model->ArgusThisFlow = (struct ArgusSystemFlow *) ArgusCalloc (1, sizeof (struct ArgusSystemFlow) + 32)) == NULL)
      ArgusLog(LOG_ERR, "%s () ArgusCalloc error %s\n", __func__,
               strerror(errno));

   model->ArgusOutputList = ArgusOutputTask->ArgusInputList;

   if ((model->ArgusThisLLC = (struct argus_llc  *) ArgusCalloc (1, sizeof (struct argus_llc ) + 32)) == NULL)
      ArgusLog (LOG_ERR, "ArgusInitModeler () ArgusCalloc error %s\n", strerror(errno));

   if ((model->ArgusThisGre = (struct argus_gre *) ArgusCalloc (1, sizeof (struct argus_gre ))) == NULL)
      ArgusLog (LOG_ERR, "ArgusInitModeler () ArgusCalloc error %s\n", strerror(errno));

   if ((model->ArgusThisGre->tflow = (struct ArgusSystemFlow *) ArgusCalloc (1, sizeof (struct ArgusSystemFlow ))) == NULL)
      ArgusLog (LOG_ERR, "ArgusInitModeler () ArgusCalloc error %s\n", strerror(errno));

   if ((model->ArgusThisGeneve = (struct argus_geneve *) ArgusCalloc (1, sizeof (struct argus_geneve ))) == NULL)
      ArgusLog (LOG_ERR, "ArgusInitModeler () ArgusCalloc error %s\n", strerror(errno));

   if ((model->ArgusThisGeneve->tflow = (struct ArgusSystemFlow *) ArgusCalloc (1, sizeof (struct ArgusSystemFlow ))) == NULL)
      ArgusLog (LOG_ERR, "ArgusInitModeler () ArgusCalloc error %s\n", strerror(errno));


   model->ArgusSeqNum = 1;
   model->ArgusReportAllTime = 1;

   if (!(model->ArgusFlowType)) {
      if (model->ArgusFlowKey & ARGUS_FLOW_KEY_CLASSIC5TUPLE)
         setArgusFlowType (model, ARGUS_BIDIRECTIONAL);
      else
         setArgusFlowType (model, ARGUS_UNIDIRECTIONAL);
   }

   model->ArgusQueueInterval.tv_usec  = 250000;
   model->ArgusListenInterval.tv_usec = 250000;

   model->ArgusIPTimeout        = (model->ArgusIPTimeout == 0) ? ARGUS_IPTIMEOUT : model->ArgusIPTimeout;
   model->ArgusTCPTimeout       = (model->ArgusTCPTimeout == 0) ? ARGUS_TCPTIMEOUT : model->ArgusTCPTimeout;
   model->ArgusICMPTimeout      = (model->ArgusICMPTimeout == 0) ? ARGUS_ICMPTIMEOUT : model->ArgusICMPTimeout;
   model->ArgusIGMPTimeout      = (model->ArgusIGMPTimeout == 0) ? ARGUS_IGMPTIMEOUT : model->ArgusIGMPTimeout;
   model->ArgusFRAGTimeout      = (model->ArgusFRAGTimeout == 0) ? ARGUS_FRAGTIMEOUT : model->ArgusFRAGTimeout;
   model->ArgusARPTimeout       = (model->ArgusARPTimeout == 0) ? ARGUS_ARPTIMEOUT : model->ArgusARPTimeout;
   model->ArgusOtherTimeout     = (model->ArgusOtherTimeout == 0) ? ARGUS_OTHERTIMEOUT : model->ArgusOtherTimeout;

   if ((tvp = getArgusFarReportInterval(model)) != NULL)
      model->ArgusStatusQueue->timeout = tvp->tv_sec;

   model->ArgusTCPflag = 1;
   model->ArgusThisDir = 0;

   ArgusInitMallocList(sizeof(struct ArgusRecordStruct));

   if (getArgusTunnelDiscovery(model))
      ArgusInitTunnelPortNumbers ();

#ifdef ARGUSDEBUG
   ArgusDebug (1, "ArgusInitModeler(%p) done\n", model);
#endif 
}


extern struct ArgusHashStats *ArgusHashTableStats;

void
ArgusQueueOutput(struct ArgusListStruct *list, struct ArgusRecordStruct *record)
{
#if defined(ARGUS_THREADS)
   pthread_mutex_lock(&list->lock);
#endif
   /* Check capacity and enqueue under the same lock: independent importers
    * can finish records at the same time. Each can hold one record in flight. */
   if ((record->hdr.type & 0xf0) == ARGUS_NETFLOW && ArgusOutputTask && list == ArgusOutputTask->ArgusInputList) {
      unsigned int limit = ArgusOutputTask->ArgusModel->ArgusCiscoQueueBytes / sizeof(*record);
#if defined(ARGUS_THREADS)
      while (list->count >= limit)
         pthread_cond_wait(&list->cond, &list->lock);
#else
      if (list->count >= limit)
         ArgusOutputProcess(ArgusOutputTask);
#endif
   }
   ArgusPushBackList(list, (struct ArgusListRecord *)record, ARGUS_NOLOCK);
#if defined(ARGUS_THREADS)
   /* One consumer drains the whole list. Only the first record in a
    * batch can find it asleep. */
   if (list->count == 1)
      pthread_cond_signal(&list->cond);
   pthread_mutex_unlock(&list->lock);
#endif
}

void
ArgusCloseModeler(struct ArgusModelerStruct *model)
{
   struct ArgusRecordStruct *argus = NULL;

   if (model) {
      struct ArgusHashTable *htbl = model->ArgusHashTable;

      if (htbl && (htbl->status & ARGUSHASHTABLETRACK)) {
#ifdef ARGUSDEBUG
         extern int ArgusHashTableMax;

         int i, size = htbl->size;
         int occupied = 0;

         for (i = 0; i < size; i++) {
            if (htbl->array[i] != NULL) {
               occupied++;
            }
         }
         ArgusDebug (1, "ArgusHashTracking: ArgusHashTableMax %d Occupied %d Size %d\n", ArgusHashTableMax, occupied, size);
#endif 
      }

      ArgusModelerCleanUp (model); 

      if (model->ArgusHashTable) {
         struct ArgusHashTable *htbl = model->ArgusHashTable;
         if (htbl != NULL) {
            if (htbl->array)
               ArgusFree(htbl->array);
            ArgusFree(htbl);
         }
         model->ArgusHashTable = NULL;
      }

      if (model->ArgusOutputList) {
         if ((argus = ArgusGenerateListRecord (model, NULL, ARGUS_STOP)) != NULL) {
            model->ArgusTotalSends++;
            ArgusQueueOutput(model->ArgusOutputList, argus);

#ifdef ARGUSDEBUG
            ArgusDebug (4, "ArgusCloseModeler(%p) pushing close record %p as rec %d\n", model, argus, ArgusGetListCount(model->ArgusOutputList));
#endif 
         } else 
            ArgusLog (LOG_ERR, "ArgusCloseModeler(%p) ArgusGenerateListRecord failed\n", model);

      }

/*
   retn->ArgusSrc           = NULL;
   retn->ArgusHashTable     = NULL;
   retn->ArgusThisFlow      = NULL;
   retn->ArgusOutputList    = NULL;
*/

      if (model->hstruct != NULL) {
         ArgusFree(model->hstruct);
         model->hstruct = NULL;
      }
      if (model->ArgusThisFlow != NULL) {
         ArgusFree(model->ArgusThisFlow);
         model->ArgusThisFlow = NULL;
      }
      ArgusDeleteCiscoTemplateCache(model);
      if (model->ArgusStatusQueue != NULL) {
         ArgusDeleteQueue(model->ArgusStatusQueue);
         model->ArgusStatusQueue = NULL;
      }
      if (model->ArgusTimeOutQueues != NULL) {
         ArgusDeleteQueue(model->ArgusTimeOutQueues);
         model->ArgusTimeOutQueues = NULL;
      }
      if (model->ArgusThisLLC != NULL) {
         ArgusFree(model->ArgusThisLLC);
         model->ArgusThisLLC = NULL;
      }
      if (model->ArgusThisGre != NULL) {
         ArgusFree(model->ArgusThisGre->tflow);
         ArgusFree(model->ArgusThisGre);
         model->ArgusThisGre = NULL;
      }

      if (model->ArgusThisGeneve != NULL) {
         ArgusFree(model->ArgusThisGeneve->tflow);
         ArgusFree(model->ArgusThisGeneve);
         model->ArgusThisGeneve = NULL;
      }

      if (!(model->status & ARGUS_MODELER_CLONE)) {
         if (model->cps != NULL) {
            ArgusFree(model->cps);
            model->cps = NULL;
         }
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (3, "ArgusCloseModeler(%p) Total Sends %d\n", model, model->ArgusTotalSends);
#endif 
}



static int ArgusProcessQueueTimeout(struct ArgusModelerStruct *, struct ArgusQueueStruct *, int, int);
#define ARGUS_QUEUE_BATCH 4096
int ArgusQMTurns = 0;

static int
ArgusOldestStatusEntry(struct ArgusQueueStruct *queue, struct ArgusFlowStruct *flow)
{
#ifdef ARGUS_THREADS
   if (queue->report_clock) pthread_mutex_lock(&queue->lock);
#endif
   int oldest = queue->end == &flow->qhdr;
#ifdef ARGUS_THREADS
   if (queue->report_clock) pthread_mutex_unlock(&queue->lock);
#endif
   return oldest;
}

/* No further packet can trigger a follow-up batch at end of input. */
void
ArgusFlushStatusQueue(struct ArgusModelerStruct *model)
{
   struct ArgusQueueStruct *queue = model->ArgusStatusQueue;
   if (queue) {
      int reports;
      do {
         reports = ArgusProcessQueueTimeout(model, queue, ARGUS_QUEUE_BATCH, 1);
#if !defined(ARGUS_THREADS)
         ArgusOutputProcess(ArgusOutputTask);
#endif
      } while (reports == ARGUS_QUEUE_BATCH);
   }
}

void *
ArgusQueueManager(void *param)
{
   struct ArgusModelerStruct *model = param;
   struct ArgusQueueStruct *queue = NULL;
   void *retn = NULL;
   /* Give reporting and expiry separate batches so neither can starve the
    * other. A full batch schedules a follow-up through ArgusUpdateTime(). */
   int remaining = ARGUS_QUEUE_BATCH;

/*
 * so there are two things to do.  
 *  1. process the status queue.  this is a FIFO
 *     queue, and any object at the end of the queue
 *     is printed and moved to the timeout queue.
 *     (objects can be moved by the packet handler,
 *      so locking is important here.
 *
 *  2. process the timeout queue.  this queue we can
 *     get to on a slower time scale, until resources
 *     are getting used up.
 */

   ArgusQMTurns++;

   if (model->ArgusStatusQueue == NULL)
      return (retn);
   if (ArgusProcessQueueTimeout(model, model->ArgusStatusQueue, ARGUS_QUEUE_BATCH, 0) == ARGUS_QUEUE_BATCH)
      model->ArgusUpdateTimer = model->ArgusGlobalTime;

   if ((model->ArgusTimeOutQueues != NULL) && (model->ArgusTimeOutQueues->count > 0)) {
      int i, cnt = model->ArgusTimeOutQueues->count;

      for (i = 0; i < cnt && remaining > 0; i++) {
         queue = (struct ArgusQueueStruct *)ArgusPopQueue (model->ArgusTimeOutQueues, ARGUS_LOCK);
         remaining -= ArgusProcessQueueTimeout(model, queue, remaining, 0);
         ArgusAddToQueue (model->ArgusTimeOutQueues, &queue->qhdr, ARGUS_LOCK);
      }
      if (remaining == 0)
         model->ArgusUpdateTimer = model->ArgusGlobalTime;
   }

#ifdef ARGUSDEBUG
   if (7 <= Argusdflag) {
      struct timeval now, testime = {0,0}, update = {1,0};
      gettimeofday(&now, 0L);

      if (testime.tv_sec == 0) {
         testime = now;
      }

      if ((now.tv_sec  > testime.tv_sec) ||
         ((now.tv_sec == testime.tv_sec) &&
          (now.tv_usec >= testime.tv_usec)) ) {

         unsigned int qs = 0, count = 0, reclaim = 0;
         int i, cnt = model->ArgusTimeOutQueues->count;

         for (i = 0; i < cnt; i++) {
            queue = (struct ArgusQueueStruct *)ArgusPopQueue (model->ArgusTimeOutQueues, ARGUS_LOCK);
            qs++;
            count   += queue->count;
            reclaim += queue->reclaim;
            ArgusAddToQueue (model->ArgusTimeOutQueues, &queue->qhdr, ARGUS_LOCK);
         }

         ArgusDebug (7, "ArgusQueueManager() turns %-4d statusQueue %-4d qs %-2d items %-4d cache %-6lld resort %-6d reclaim %-6d new %-6lld sends %-8lld bsends %-8lld\n",
                       ArgusQMTurns, model->ArgusStatusQueue->count, qs, count, model->ArgusTotalCacheHits, model->ArgusStatusQueue->reclaim, reclaim,
                       model->ArgusTotalNewFlows, model->ArgusTotalSends, model->ArgusTotalBadSends);

         testime.tv_sec  += update.tv_sec;
         testime.tv_usec += update.tv_usec;

         if (model->ArgusSrc->timeStampType == ARGUS_TYPE_UTC_NANOSECONDS) {
            if (testime.tv_usec >= 1000000000) {
               testime.tv_sec++;
               testime.tv_usec -= 1000000000;
            }
         } else {
            if (testime.tv_usec >= 1000000) {
               testime.tv_sec++;
               testime.tv_usec -= 1000000;
            }
         }
      }
   }
#endif 
 
   return (retn);
}


static int
ArgusProcessQueueTimeout (struct ArgusModelerStruct *model, struct ArgusQueueStruct *queue, int budget, int draining)
{
   struct ArgusFlowStruct *last = NULL;
   int done = 0, count = 0;

   queue->turns++;
#if defined(ARGUS_THREADS)
   pthread_mutex_lock(&queue->lock);
#endif
   while (!done && count < budget) {
      if (queue->start != NULL) {
         struct ArgusQueueHeader *entry = queue->end;
         if (entry) {
            struct timeval *now;
            now = &model->ArgusGlobalTime;

            if (queue == model->ArgusStatusQueue) {
               if (draining || ArgusCheckTimeout(model, &entry->qtime, now, getArgusFarReportInterval(model))) {
                  struct ArgusFlowStruct *frag;

                  count++;
                  ArgusRemoveFromQueue(queue, entry, ARGUS_NOLOCK);
                  if (entry->status == ARGUS_QUEUE_INTERFACE_MAR) {
                     ArgusFinishInterfaceMarker(entry, model->ArgusOutputList);
                     continue;
                  }
                  last = (struct ArgusFlowStruct *)entry;

                  if ((frag = (struct ArgusFlowStruct *)last->frag.start) != NULL) {
                     struct timeval timeout = {2,0};
                     do {
                        struct ArgusFlowStruct *nxt = (struct ArgusFlowStruct *)frag->qhdr.nxt;
                        ArgusUpdateParentFlow(model, frag);

                        if (ArgusCheckTimeout(model, &frag->qhdr.qtime, now, &timeout))
                           ArgusDeleteObject(frag);

                        frag = nxt;

                     } while (last->frag.start && (frag != (struct ArgusFlowStruct *)last->frag.start));
                  }

                  if (!(last->status & ARGUS_RECORD_WRITTEN)) {
                     ArgusSendFlowRecord (model, last, last->status);
                  }

                  if (!draining && last->timeout > 0) {
                     /* F-1 fix: ArgusTimeOutQueue[] has ARGUSTIMEOUTQS elements, valid indices
                      * 0..ARGUSTIMEOUTQS-1. Clamping to ARGUSTIMEOUTQS itself is an off-by-one --
                      * that value is one past the end of the array. */
                     if (last->timeout > ARGUSTIMEOUTQS - 1)
                        last->timeout = ARGUSTIMEOUTQS - 1;

                     if (model->ArgusTimeOutQueue[last->timeout] == NULL) {
                        model->ArgusTimeOutQueue[last->timeout] = ArgusNewQueue();
                        model->ArgusTimeOutQueue[last->timeout]->timeout = last->timeout;
                        ArgusPushQueue(model->ArgusTimeOutQueues, &model->ArgusTimeOutQueue[last->timeout]->qhdr, ARGUS_LOCK);
                     }

                     ArgusPushQueue(model->ArgusTimeOutQueue[last->timeout], &last->qhdr, ARGUS_LOCK);

                  } else
                     ArgusDeleteObject(last);

               } else {
                  done++;
               }

            } else {
               struct timeval timeout = {0,0};
               last = (struct ArgusFlowStruct *)entry;
               int tcpFallow = 0;
               timeout.tv_sec = queue->timeout;

               if (ArgusCheckTimeout(model, &last->qhdr.qtime, now, &timeout)) {
                  count++;
                  ArgusRemoveFromQueue(queue, &last->qhdr, ARGUS_NOLOCK);
                  if (queue != model->ArgusFallowQueue && last->timeout == model->ArgusTCPTimeout &&
                      (last->canon.net.hdr.subtype == ARGUS_TCP_INIT ||
                       last->canon.net.hdr.subtype == ARGUS_TCP_STATUS ||
                       last->canon.net.hdr.subtype == ARGUS_TCP_PERF)) {
                     if (model->ArgusTCPFallowTimeout != 0) {
                        struct ArgusTCPObject *tcpExt = (struct ArgusTCPObject *)&last->canon.net.net_union.tcp;
                        unsigned int state = tcpExt->state;

                        if ((state != TCPS_LISTEN) && (state != TCPS_CLOSED) && (state != TCPS_CLOSING)) {
                           last->timeout = model->ArgusTCPFallowTimeout;
                           tcpFallow = 1;
                        }
                     }
                  }

                  if (tcpFallow) {
                     /* Equal durations must never re-lock the current
                      * queue or mix fallow TCP with unrelated protocols. */
                     if (!model->ArgusFallowQueue) {
                        struct ArgusQueueStruct *fallow = ArgusNewQueue();
                        fallow->timeout = last->timeout;
                        ArgusPushQueue(model->ArgusTimeOutQueues, &fallow->qhdr, ARGUS_LOCK);
                        model->ArgusFallowQueue = fallow;
                     }
                     ArgusPushQueue(model->ArgusFallowQueue, &last->qhdr, ARGUS_LOCK);
                  } else 
                     ArgusDeleteObject(last);

               } else {
                  done++;
               }
            }

         } else
            done++;

      } else 
         done++;
   }
#if defined(ARGUS_THREADS)
   pthread_mutex_unlock(&queue->lock);
#endif

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusProcessQueueTimeout(%p, %p) timeout %d, remaining %d records\n", model, queue, count, queue->count);
#endif 
   return count;
}

void ArgusModelerStats(struct ArgusModelerStruct *);

void
ArgusModelerStats(struct ArgusModelerStruct *model)
{

}


#include <argus_ethertype.h>

#if !defined(__OpenBSD__)
#include <netinet/if_ether.h>
#endif

int ArgusProcessISLHdr (struct ArgusModelerStruct *, struct ether_header *, int);
int ArgusProcessNetbeuiHdr (struct ArgusModelerStruct *, struct ether_header *, int);
int ArgusProcessNetbiosHdr (struct ArgusModelerStruct *, struct ether_header *, int);
int ArgusProcessIsoclnsHdr (struct ArgusModelerStruct *, struct ether_header *, int);


#define ARGUS_ISL_ETHERHDR_LEN      26

int
ArgusProcessISLHdr (struct ArgusModelerStruct *model, struct ether_header *ep, int length)
{
   int type = (((unsigned char *)ep)[5] >> 4) & 0x0F;
   int retn = 0;

#define ARGUS_ISLTYPE_ETHER      0x0
#define ARGUS_ISLTYPE_TR         0x0
#define ARGUS_ISLTYPE_FDDI      0x2
#define ARGUS_ISLTYPE_ATM      0x3

   switch (type) {
      case ARGUS_ISLTYPE_ETHER:
         model->ArgusThisLength -= ARGUS_ISL_ETHERHDR_LEN;
         model->ArgusSnapLength -= ARGUS_ISL_ETHERHDR_LEN;
         model->ArgusThisUpHdr = ((unsigned char *)ep + ARGUS_ISL_ETHERHDR_LEN);
         model->ArgusThisEncaps |= ARGUS_ENCAPS_ISL;

         ep = (struct ether_header *) ((unsigned char *)ep + ARGUS_ISL_ETHERHDR_LEN);
         retn = ArgusProcessEtherHdr(model, ep, length - ARGUS_ISL_ETHERHDR_LEN);
   }
   return (retn);
}

int
ArgusProcessNetbeuiHdr (struct ArgusModelerStruct *model, struct ether_header *ep, int length)
{
   int retn = 0;
   return (retn);
}

int
ArgusProcessNetbiosHdr (struct ArgusModelerStruct *model, struct ether_header *ep, int length)
{
   int retn = 0;
   return (retn);
}


int
ArgusProcessIsoclnsHdr (struct ArgusModelerStruct *model, struct ether_header *ep, int length)
{
   int retn = 0;
   unsigned char *ptr = (unsigned char *)ep;

   ptr += 3;

   switch (*ptr) {
      case ARGUS_CLNS: model->ArgusThisNetworkFlowType = ARGUS_CLNS; break;
      case ARGUS_ESIS: model->ArgusThisNetworkFlowType = ARGUS_ESIS; break;
      case ARGUS_ISIS: model->ArgusThisNetworkFlowType = ARGUS_ISIS; break;
      case 0:          model->ArgusThisNetworkFlowType = ARGUS_NULLNS; break;
      default:         model->ArgusThisNetworkFlowType = ARGUS_CLNS; break;
   }

/*
   model->ArgusThisLength -= sizeof(struct argus_llc);
   model->ArgusSnapLength -= sizeof(struct argus_llc);
   model->ArgusThisUpHdr = (ptr + sizeof(struct argus_llc));
*/
   model->ArgusThisLength -= 3;
   model->ArgusSnapLength -= 3;

   model->ArgusThisUpHdr = ptr;
   model->ArgusThisEncaps |= ARGUS_ENCAPS_LLC;
   return (retn);
}

#if !defined(IPV6_VERSION_MASK)
#define IPV6_VERSION_MASK   0xF0
#define IPV6_VERSION      0x60
#endif

unsigned short
ArgusDiscoverNetworkProtocol (unsigned char *ptr)
{
   unsigned short retn = ETHERTYPE_MPLS;

/* test for IPv4, IPv6, and vlan tags */

   if (ptr != NULL) {
      if ((((struct ip *)ptr)->ip_v == 4) && (((struct ip *)ptr)->ip_hl >= 5) &&
                (ntohs(((struct ip *)ptr)->ip_len) >= 20)) {
         retn = ETHERTYPE_IP;
      } else {
         if (((((struct ip6_hdr *)ptr)->ip6_vfc & IPV6_VERSION_MASK) == IPV6_VERSION) &&
                (ntohs(((struct ip6_hdr *)ptr)->ip6_plen) <= 2048)) {
            retn = ETHERTYPE_IPV6;
         } else {
            switch (ntohs(*(unsigned short *)(ptr + 2))) {
               case ETHERTYPE_IP:
               case ETHERTYPE_IPV6:
                  retn = ETHERTYPE_8021Q;
                  break;
               default:
                  retn = ARGUS_ETHER_HDR;
            }
         }
      }
   }

   return (retn);
}

void
ArgusParseMPLSLabel (unsigned int value, unsigned int *label, unsigned char *exp, unsigned char *bos, unsigned char *ttl)
{
   *label = value >> 12;
   *exp   = (value >> 9) & 0x07;
   *bos   = (value >> 8) & 0x01;
   *ttl   =  value & 0xFF;
}


/*
   ArgusProcessPacketHdrs - this routine should take in a pointer and
      a packet header type and process that header, returning the next
      layer type, or zero if the routine has found the IP layer.
      This is the entry point for handling packets from any of the
      source interface layers.
*/


int ArgusProcessPacketHdrs (struct ArgusModelerStruct *, char *, int, int);
int ArgusProcessPPPoEHdr (struct ArgusModelerStruct *, char *, int);
int ArgusProcessLLCHdr (struct ArgusModelerStruct *, char *, int);
int ArgusProcess80211Hdr (struct ArgusModelerStruct *, char *, int);
int ArgusProcessUDToEHdr (struct ArgusModelerStruct *, char *, int);
static void ArgusParsePrpSupervision(struct ArgusModelerStruct *, const unsigned char *);


static inline void
ArgusMatchIPv6NextHeader(struct ArgusModelerStruct *model, unsigned char nxt)
{
   /* Protocol slot zero selects IPv4; in IPv6 zero means Hop-by-Hop Options. */
   if (ArgusDumpTask->ppc && nxt != IPPROTO_HOPOPTS && ArgusDumpTask->ppc[nxt])
      model->ArgusMatchProtocol++;
}

int
ArgusProcessPacketHdrs (struct ArgusModelerStruct *model, char *p, int length, int type)
{
   int retn = 0;

   switch (type) {
      case ETHERTYPE_TRANS_BRIDGE:
      case ARGUS_ETHER_HDR:
         model->ArgusThisNetworkFlowType = ARGUS_ETHER_HDR;
         if ((retn = ArgusProcessEtherHdr(model, (struct ether_header *)p, length)) < 0)
            model->ArgusThisUpHdr = (void *)p;
         break;

      case ARGUS_802_11_HDR:
         model->ArgusThisNetworkFlowType = type;
         if ((retn = ArgusProcess80211Hdr(model, p, length)) < 0)
            model->ArgusThisUpHdr = (void *)p;
         break;

      case ETHERTYPE_PPP:
         model->ArgusThisNetworkFlowType = type;
         if ((retn = ArgusProcessPPPHdr(model, p, length)) < 0)
            model->ArgusThisUpHdr = (void *)p;
         break;

      case ETHERTYPE_PPPOED:
      case ETHERTYPE_PPPOES:
         model->ArgusThisNetworkFlowType = type;
         if ((retn = ArgusProcessPPPoEHdr(model, p, length)) < 0)
            model->ArgusThisUpHdr = (void *)p;
         break;

      case ETHERTYPE_UDTOE:
         model->ArgusThisNetworkFlowType = type;
         if ((retn = ArgusProcessUDToEHdr (model, p, length)) < 0)
            model->ArgusThisUpHdr = (void *)p;
         break;

       case ETHERTYPE_8021Q:
       case 0x88A8:             /* IEEE 802.1ad provider bridging */
       case ETHERTYPE_VMAN:
       case 0x9200: {
         model->ArgusThisNetworkFlowType = type;

         /* Bug found during Tier 1b verification (same root-cause class as F-9/
          * F-16-22): this case unconditionally read up to 5 bytes (the two
          * ntohs() reads below, plus p[0]-p[4] for the ISL magic-number check
          * further down) with no captured-length check at all. */
         if (!BYTESCAPTURED(model, *p, 5))
            break;

         model->ArgusThisPacket8021QEncaps = ntohs(*(unsigned short *)(p));
         model->ArgusThisEncaps |= ARGUS_ENCAPS_8021Q;

         retn = ntohs(*(unsigned short *)(p + 2));

         if (retn <= ETHERMTU) {  /* 802.3 Encapsulation */
            if (p[0] == 0x01 && p[1] == 0x00 &&
                p[2] == 0x0C && p[3] == 0x00 && p[4] == 0x00) {
                return (ArgusProcessISLHdr (model, (struct ether_header *)p, length));
            }

            model->ArgusThisUpHdr  += 4;
            model->ArgusThisLength -= 4;
            model->ArgusSnapLength -= 4;

            p = (void *) model->ArgusThisUpHdr;
            if ((retn = ArgusProcessLLCHdr(model, p, length)) < 0)
               model->ArgusThisUpHdr = (void *)p;

         } else {
            model->ArgusThisUpHdr += 4;
            model->ArgusThisLength -= 4;
            model->ArgusSnapLength -= 4;
         }
         break;
      }

      case ETHERTYPE_MPLS_MULTI:
      case ETHERTYPE_MPLS: {
         unsigned char exp, bos = 0, ttl;
         unsigned int labelbuf, *label = &labelbuf;

         model->ArgusThisNetworkFlowType = type;
         while (!(bos)) {
            /* F-19 fix: the label-stack walk previously read 4 bytes per iteration
             * with no check that they were actually captured -- since the loop only
             * terminates on the attacker-controlled bottom-of-stack bit, a truncated
             * capture or a crafted non-bottom-of-stack label sequence could walk the
             * read pointer arbitrarily far past the captured buffer. */
            if (!BYTESCAPTURED(model, *(unsigned int *)model->ArgusThisUpHdr, 4))
               break;
            unsigned int tlabel = ntohl(*(unsigned int *)(model->ArgusThisUpHdr));
            if (!(model->ArgusThisMplsLabelIndex)) {
               model->ArgusThisMplsLabel = tlabel;
               model->ArgusThisMplsLabelIndex++;
            }
            ArgusParseMPLSLabel (tlabel, label, &exp, &bos, &ttl);
            model->ArgusThisUpHdr  += 4;
            model->ArgusThisLength -= 4;
            model->ArgusSnapLength -= 4;
            model->ArgusThisEncaps |= ARGUS_ENCAPS_MPLS;

            /* ArgusDiscoverNetworkProtocol reads up to 6 bytes (struct ip6_hdr's
             * ip6_plen field, at byte offset 4-5) from ArgusThisUpHdr -- confirm
             * those bytes are captured before calling it (same F-19 root cause). */
            if (BYTESCAPTURED(model, *model->ArgusThisUpHdr, 6))
               retn = ArgusDiscoverNetworkProtocol(model->ArgusThisUpHdr);
            else
               break;
         }
         break;
      }

      case IPPROTO_IPIP:
      case ETHERTYPE_IP: {
         struct ip *ip = (struct ip *) p;

         if (STRUCTCAPTURED(model,*ip) && (ip->ip_v == 4)) {
            model->ArgusThisNetworkFlowType = ETHERTYPE_IP;

            if (ArgusDumpTask->ppc && (ArgusDumpTask->ppc[0] == 1))
               model->ArgusMatchProtocol++;

            int fragment = ntohs(ip->ip_off) & (IP_MF | 0x1fff);
            if (fragment || (ip->ip_len == 0) || (ntohs(ip->ip_len) >= 20)) {
               model->ArgusThisIpHdr = (void *)ip;

               if (ArgusDumpTask->ppc && (ArgusDumpTask->ppc[ip->ip_p] == 1))
                  model->ArgusMatchProtocol++;

               /* Noninitial fragments have no tunnel header at offset zero. */
               if ((fragment & 0x1fff) || (fragment && !ArgusIPv4FragmentLength(ip, length)))
                  break;

               switch (ip->ip_p) {
                  case IPPROTO_TTP: { /* Preparation for Juniper TTP */
                     model->ArgusThisEncaps |= ARGUS_ENCAPS_IP;
                     retn = ArgusProcessTtpHdr(model, ip, length);
                     break;
                  }
                  case IPPROTO_UDP: { /* RCP 4380 */
                     if (getArgusTunnelDiscovery(model)) {
                        model->ArgusThisEncaps |= ARGUS_ENCAPS_IP;
                        retn = ArgusProcessUdpHdr(model, ip, length);
                     }
                     break;
                  }
                  case IPPROTO_GRE: { /* RFC 2784 */
                     model->ArgusThisEncaps |= ARGUS_ENCAPS_IP;
                     retn = ArgusProcessGreHdr(model, ip, length);
                     break;
                  }
                  default:
                     retn = 0;
                     break;
               }
            }
            break;
         }
// FALL THROUGH TO V6
      }

      case ETHERTYPE_IPV6: {
         struct ip *ip = (struct ip *) p;
         struct ip6_hdr *ipv6 = (struct ip6_hdr *) p;
      
         if (!(STRUCTCAPTURED(model,*ip) && (ip->ip_v == 6))) 
            break;

         /* Confirm the full IPv6 header is captured before reading ip6_nxt below --
          * mirrors the equivalent IPv4 check added at the ETHERTYPE_IP case above. */
         if (!STRUCTCAPTURED(model, *ipv6))
            break;

         model->ArgusThisNetworkFlowType = type;
         model->ArgusThisIpHdr = (void *)p;

         ArgusMatchIPv6NextHeader(model, ipv6->ip6_nxt);

         switch (ipv6->ip6_nxt) {
            case IPPROTO_IPIP: {                         // IPNIP
               model->ArgusThisUpHdr  += sizeof(*ipv6);
               model->ArgusThisLength -= sizeof(*ipv6);
               model->ArgusSnapLength -= sizeof(*ipv6);
               model->ArgusThisEncaps |= ARGUS_ENCAPS_IPV6;
               retn = ipv6->ip6_nxt;
               break;
            }
            case IPPROTO_TTP: { /* Preparation for Juniper TTP */
               model->ArgusThisEncaps |= ARGUS_ENCAPS_IPV6;
               retn = ArgusProcessTtpHdr(model, (void *)p, length);
               break;
            }
            case IPPROTO_UDP: { /* RCP 4380 */
               if (getArgusTunnelDiscovery(model)) {
                  model->ArgusThisEncaps |= ARGUS_ENCAPS_IPV6;
                  retn = ArgusProcessUdpHdr(model, (void *)p, length);
               }
               break;
            }
            case IPPROTO_GRE: { /* RFC 2784 */
               model->ArgusThisEncaps |= ARGUS_ENCAPS_IPV6;
               retn = ArgusProcessGreHdr(model, (void *)p, length);
               break;
            }
            default:
               retn = 0;
               break;
	 }
         break;
      }

       case ETHERTYPE_ARP:
       case ETHERTYPE_REVARP: {
           model->ArgusThisNetworkFlowType = type;
           retn = 0;
           break;
       }

       case ETHERTYPE_PRP:
          /* EtherType 0x88fb is supervision at this point: an RCT can only
           * occur at the already-classified Ethernet tail.  Leave
           * ArgusThisUpHdr at the supervision body so -C captures that body
           * through the normal User Data DSR path. */
          model->ArgusThisNetworkFlowType = type;
          ArgusParsePrpSupervision(model, (const unsigned char *)p);
          retn = 0;
          break;

       default:
         model->ArgusThisUpHdr = (void *)p;
         retn = 0;
         break;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (9, "ArgusProcessPacketHdrs(%p, %p, %d, %d) returning %d\n", model, p, length, type, retn);
#endif 

   return (retn);
}

struct teredoAuthHeader {
   unsigned char idlen, aulen;
};

struct teredoOriginHdr {
   unsigned char idlen, aulen;
};

#include <netinet/ip6.h>

struct teredo {
   unsigned short tid;
   struct teredoAuthHeader tauth;
};

struct ttp_header {
  u_char type;
  u_char priority;
  u_char proto;
  u_char queue;
  u_int ifl_input;
  u_short len;
  u_short destmask;
  u_int nh_index;
  u_int hint;
};


unsigned short
ArgusProcessTtpHdr (struct ArgusModelerStruct *model, struct ip *ip, int length)
{
   int retn = 0;
   int hlen = ip->ip_hl << 2;
   struct ttp_header *ttp = (struct ttp_header *) ((char *)ip + hlen);

   if (STRUCTCAPTURED(model, *ttp)) {
      ttp->ifl_input = ntohl(ttp->ifl_input);
      ttp->len       = ntohs(ttp->len);
      ttp->destmask  = ntohs(ttp->destmask);
      ttp->nh_index  = ntohl(ttp->nh_index);
      ttp->hint      = ntohl(ttp->hint);

      switch(ttp->type) {
         case 0x1:
         case 0x2: {
            int slen = (hlen + sizeof(*ttp));
            length -= slen;
            model->ArgusThisUpHdr  += slen;
            model->ArgusSnapLength -= slen;
            model->ArgusThisLength -= slen;
            retn = ArgusProcessPacketHdrs (model, (char *)(ttp + 1), length, ARGUS_ETHER_HDR);
            break;
         }

         case 0x3:
         case 0x4: {
            int slen = (hlen + sizeof(*ttp));
            length -= slen;
            model->ArgusThisUpHdr  += slen;
            model->ArgusSnapLength -= slen;
            model->ArgusThisLength -= slen;
            retn = ArgusProcessPacketHdrs (model, (char *)(ttp + 1), length, ETHERTYPE_IP);
            break;
         }

         case 0x0:
         default:
            break;
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusProcessTtpHdr(%p, %p, %d) returning 0x%x\n", model, ip, length, retn);
#endif 
   return (retn);
}


void ArgusInitUDPTunnelPortNumbers (void);

void
ArgusInitTunnelPortNumbers (void)
{
   int i = 0;
   bzero (ArgusTransportParseRoutines, sizeof(ArgusTransportParseRoutines));
   for (i = 0; i < MAX_PORT_ALG_TYPES; i++) {
      ArgusTransportParseRoutines[RaPortAlgorithmTable[i].port] = RaPortAlgorithmTable[i].parse;
   }
}

/* Bound the outer datagram before handing its payload to a tunnel decoder. */
static int
ArgusTunnelIPHeaderLength(struct ArgusModelerStruct *model, struct ip *ip, int *wire, int *captured)
{
   int hlen, iplen;
   *captured = ArgusAvailableBytes(model, (unsigned char *)ip);
   if (*captured < (int)sizeof(*ip))
      return 0;
   if (ip->ip_v == 4) {
      model->ArgusThisNetworkFlowType = ETHERTYPE_IP;
      hlen = ip->ip_hl << 2;
      if (hlen < (int)sizeof(*ip))
         return 0;
      iplen = ntohs(ip->ip_len);
      if (!iplen)
         iplen = *wire;
   } else {
      struct ip6_hdr *ipv6 = (struct ip6_hdr *) ip;
      if (ip->ip_v != 6 || *captured < (int)sizeof(*ipv6))
         return 0;
      model->ArgusThisNetworkFlowType = ETHERTYPE_IPV6;
      hlen = sizeof(*ipv6);
      iplen = hlen + ntohs(ipv6->ip6_plen);
   }
   if (*wire > model->ArgusThisLength)
      *wire = model->ArgusThisLength;
   if (*wire > iplen)
      *wire = iplen;
   if (*captured > *wire)
      *captured = *wire;
   return *captured >= hlen ? hlen : 0;
}

unsigned short
ArgusProcessUdpHdr (struct ArgusModelerStruct *model, struct ip *ip, int length)
{
   struct udphdr *up;
   unsigned short (*parse)(struct ArgusModelerStruct *, void *);
   int retn, udplen, captured, iplen = length;
   int hlen = ArgusTunnelIPHeaderLength(model, ip, &iplen, &captured);
   if (!hlen || captured - hlen < (int)sizeof(*up))
      return 0;
   up = (struct udphdr *)((unsigned char *)ip + hlen);
   parse = ArgusTransportParseRoutines[ntohs(up->uh_dport)];
   if (!parse)
      parse = ArgusTransportParseRoutines[ntohs(up->uh_sport)];
   udplen = ntohs(up->uh_ulen);
   if (!parse || udplen < (int)sizeof(*up))
      return 0;

   /* All inner decoders inherit the enclosing IP and UDP bounds. */
   if (iplen > hlen + udplen)
      iplen = hlen + udplen;
   model->ArgusThisLength = iplen;
   if (captured > iplen)
      captured = iplen;
   model->ArgusSnapLength = captured;
   model->ArgusThisSnapEnd = (unsigned char *)ip + captured;
   retn = parse(model, up + 1);

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusProcessUdpHdr(%p, %p, %d) returning 0x%x\n", model, ip, length, retn);
#endif 

   return (retn);
}

extern unsigned short ArgusParseGre (struct ArgusModelerStruct *, struct ip *, int);
extern unsigned short ArgusParseGeneve (struct ArgusModelerStruct *, void *);

static void
ArgusResetPrpPacketState(struct ArgusModelerStruct *model)
{
   if (model != NULL)
      memset(&model->ArgusThisPrp, 0, sizeof(model->ArgusThisPrp));
}


static void
ArgusResetPrpRctPacketState(struct ArgusModelerStruct *model)
{
   if (model != NULL)
      memset(&model->ArgusThisPrp.rct, 0, sizeof(model->ArgusThisPrp.rct));
}


static int
ArgusPrpVlanEtherType(unsigned short type)
{
   return ((type == ETHERTYPE_8021Q) ||
           (type == 0x88A8) ||       /* IEEE 802.1ad provider bridging */
           (type == ETHERTYPE_VMAN) ||
           (type == 0x9200));
}


static int
ArgusPrpVlanLength(const unsigned char *frame, unsigned int frame_len,
                   unsigned int *vlan_len)
{
   unsigned int offset = ETHER_HDRLEN;
   unsigned short type;

   if ((frame == NULL) || (frame_len < ETHER_HDRLEN) || (vlan_len == NULL))
      return (0);

   type = EXTRACT_16BITS(frame + 12);
   while (ArgusPrpVlanEtherType(type)) {
      if ((frame_len - offset) < 4)
         return (0);
      type = EXTRACT_16BITS(frame + offset + 2);
      offset += 4;
   }

   *vlan_len = offset - ETHER_HDRLEN;
   return (1);
}


/*
 * Return 0 when this position has no PRP-1 suffix, 1 for a malformed PRP
 * candidate, and 2 for a fully validated PRP-1 RCT.
 */
static int
ArgusPrpReadRct(const unsigned char *rct, unsigned int expected_lsdu,
                 struct ArgusPrpRctPacketState *state)
{
   unsigned short lan_id_and_lsdu_size, lan_id;

   if ((rct == NULL) || (state == NULL) ||
       (EXTRACT_16BITS(rct + 4) != ETHERTYPE_PRP))
      return (0);

   memset(state, 0, sizeof(*state));
   state->status = ARGUS_PRP_RCT_INVALID;
   lan_id_and_lsdu_size = EXTRACT_16BITS(rct + 2);
   lan_id = (lan_id_and_lsdu_size & ARGUS_PRP_LAN_ID_MASK) >> 12;
   state->lan_id = lan_id;

   if (((lan_id == ARGUS_PRP_LAN_A_ID) || (lan_id == ARGUS_PRP_LAN_B_ID)) &&
       ((lan_id_and_lsdu_size & ARGUS_PRP_LSDU_SIZE_MASK) == expected_lsdu)) {
      state->status = ARGUS_PRP_RCT_VALID;
      state->version = 1;
      state->sequence = EXTRACT_16BITS(rct);
      return (2);
   }

   return (1);
}


static int ArgusPrpBytesAreZero(const unsigned char *, unsigned int);

/* Return the independently known payload extent. Never fall back to the
 * opaque-frame heuristic for a malformed header of a recognized protocol. */
static int
ArgusPrp0Payload(unsigned int type, const unsigned char *p, unsigned int n,
                 unsigned int *used, int heuristic)
{
   if (type == ETHERTYPE_IP) {
      if (n < 20 || (p[0] >> 4) != 4 || (p[0] & 15) < 5)
         return 0;
      *used = EXTRACT_16BITS(p + 2);
      return *used >= (p[0] & 15) * 4U && *used <= n;
   } else if (type == ETHERTYPE_IPV6) {
      if (n < 40 || (p[0] >> 4) != 6 || !EXTRACT_16BITS(p + 4))
         return 0;
      *used = 40U + EXTRACT_16BITS(p + 4);
      return *used <= n;
   } else if (type <= 1500) {
      *used = type;
      return *used <= n;
   } else if (type == ETHERTYPE_PRP) {
      unsigned int pos;
      if (n < 4 || (EXTRACT_16BITS(p) & 0xfff) != 0 ||
          (p[2] != ARGUS_PRP_SUPERVISION_NODE_ACCEPT && p[2] != ARGUS_PRP_SUPERVISION_NODE_DISCARD) ||
          (p[3] != 6 && p[3] != 12))
         return 0;
      pos = 4U + p[3];
      if (pos + 2 <= n && (p[pos] == ARGUS_PRP_SUPERVISION_TLV_REDBOX ||
                            p[pos] == ARGUS_PRP_SUPERVISION_TLV_VDAN) && p[pos+1] == 6)
         pos += 8;
      *used = pos;
      return pos <= n;
   }
   *used = 0;
   return heuristic;
}

/* A suffixless four-byte trailer must lie outside the advertised payload.
 * Only allow intervening/following padding on minimum-sized frames. A
 * placement supported by two FCS interpretations counts just once. */
static void
ArgusParsePrp0(struct ArgusModelerStruct *model, const unsigned char *frame,
               unsigned int len, unsigned int vlan)
{
   unsigned int start = ETHER_HDRLEN + vlan, used, fcs, found = 0;
   const unsigned char *p = frame + start;
   if (!ArgusPrp0Payload(EXTRACT_16BITS(p-2), p, len-start, &used, model->ArgusPrp0Heuristic))
      return;
   for (fcs = 0; fcs <= 4; fcs += 4) {
      unsigned int end = len-fcs, pos;
      if (end < start + used + 4)
         continue;
      for (pos = (used && end <= 60+vlan) ? start+used : end-4; pos <= end-4; pos++) {
         unsigned int word = EXTRACT_16BITS(frame+pos+2);
         unsigned int lan = word >> 12;
         if ((lan != ARGUS_PRP_LAN_A_ID && lan != ARGUS_PRP_LAN_B_ID) ||
             (word & 0xfff) != pos+4-start)
            continue;
         if (used && pos != start+used &&
             (end > 60+vlan || !ArgusPrpBytesAreZero(p+used, pos-start-used)))
            continue;
         if (!ArgusPrpBytesAreZero(frame+pos+4, end-pos-4))
            continue;
         if (found && found != pos)
            return;
         found = pos;
      }
   }
   if (found) {
      struct ArgusPrpRctPacketState *s = &model->ArgusThisPrp.rct;
      s->offset = found;
      s->sequence = EXTRACT_16BITS(frame+found);
      s->lan_id = frame[found+2] >> 4;
      s->status = ARGUS_PRP_RCT_VALID;
   }
}

/*
 * PRP-1's LSDU size includes the RCT and excludes the Ethernet header, VLAN
 * headers, and (when present) FCS.  A capture has no explicit FCS indicator,
 * so accept a normal tail or a separately validated RCT-before-FCS tail, but
 * reject a frame that satisfies both interpretations.
 */
static void
ArgusParsePrpRct(struct ArgusModelerStruct *model, struct ether_header *ep,
                  int length)
{
   const unsigned char *frame, *rct;
   unsigned int frame_len, capture_len, vlan_len;
   unsigned int expected_lsdu;
   int normal = 0, with_fcs = 0;
   struct ArgusPrpRctPacketState normal_state, fcs_state;

   ArgusResetPrpRctPacketState(model);

   if ((model == NULL) || (ep == NULL) || (length <= 0) ||
       (model->ArgusThisSnapEnd == NULL))
      return;

   frame = (const unsigned char *)ep;
   if ((unsigned char *)frame > model->ArgusThisSnapEnd)
      return;

   capture_len = (unsigned int)(model->ArgusThisSnapEnd - (unsigned char *)frame);
   frame_len = (unsigned int)length;

   /* Keep the original synthetic-or-physical Ethernet extent so the
    * supervision parser can distinguish a truncated capture from a malformed
    * TLV even after the regular dispatcher has advanced ArgusThisUpHdr. */
   model->ArgusThisPrp.rct.frame_length = frame_len;

   if ((frame_len > capture_len) || (frame_len < (ETHER_HDRLEN + ARGUS_PRP_RCT_LEN)))
      return;

   if (!ArgusPrpVlanLength(frame, frame_len, &vlan_len))
      return;

   /* VLAN tags are part of the Ethernet framing, not the LSDU.  Do not let
    * a short tagged frame make the candidate RCT overlap its VLAN headers. */
   if (frame_len < (ETHER_HDRLEN + vlan_len + ARGUS_PRP_RCT_LEN))
      return;

   memset(&normal_state, 0, sizeof(normal_state));
   memset(&fcs_state, 0, sizeof(fcs_state));

   expected_lsdu = frame_len - ETHER_HDRLEN - vlan_len;
   rct = frame + frame_len - ARGUS_PRP_RCT_LEN;
   normal = ArgusPrpReadRct(rct, expected_lsdu, &normal_state);

   if (frame_len >= (ETHER_HDRLEN + vlan_len + ARGUS_PRP_RCT_LEN + ARGUS_PRP_FCS_LEN)) {
      expected_lsdu = frame_len - ARGUS_PRP_FCS_LEN - ETHER_HDRLEN - vlan_len;
      rct = frame + frame_len - ARGUS_PRP_FCS_LEN - ARGUS_PRP_RCT_LEN;
      with_fcs = ArgusPrpReadRct(rct, expected_lsdu, &fcs_state);
   }

   if ((normal == 2) && (with_fcs == 2)) {
      /* Do not guess whether four trailing bytes are FCS or payload. */
      ArgusResetPrpRctPacketState(model);
   } else if (normal == 2) {
      model->ArgusThisPrp.rct = normal_state;
      model->ArgusThisPrp.rct.offset = frame_len - ARGUS_PRP_RCT_LEN;
   } else if (with_fcs == 2) {
      model->ArgusThisPrp.rct = fcs_state;
      model->ArgusThisPrp.rct.offset = frame_len - ARGUS_PRP_FCS_LEN - ARGUS_PRP_RCT_LEN;
   } else {
      ArgusParsePrp0(model, frame, frame_len, vlan_len);
      if (model->ArgusThisPrp.rct.status != ARGUS_PRP_RCT_VALID) {
         if (normal == 1)
            model->ArgusThisPrp.rct = normal_state;
         else if (with_fcs == 1)
            model->ArgusThisPrp.rct = fcs_state;
      }
   }

   model->ArgusThisPrp.rct.frame_length = frame_len;
}


static int
ArgusPrpBytesAreZero(const unsigned char *ptr, unsigned int length)
{
   unsigned int i;

   for (i = 0; i < length; i++)
      if (ptr[i] != 0)
         return (0);

   return (1);
}


static void
ArgusPrpSetClaim(struct ArgusPrpSupervisionPacketState *state,
                 unsigned char *target, unsigned int flag,
                 const unsigned char *value)
{
   if (!(state->flags & flag)) {
      bcopy(value, target, 6);
      state->flags |= flag;
   } else if (bcmp(target, value, 6)) {
      state->flags |= ARGUS_PRP_SUPERVISION_CLAIM_CONFLICT;
   }
}


static void
ArgusPrpSetMalformedSupervision(struct ArgusPrpSupervisionPacketState *state)
{
   state->flags |= ARGUS_PRP_SUPERVISION_MALFORMED;
   state->flags &= ~ARGUS_PRP_SUPERVISION_VALID;
   state->status = ARGUS_PRP_SUPERVISION_PARSE_INVALID;
}


static void
ArgusPrpSetShortSupervision(struct ArgusPrpSupervisionPacketState *state,
                            unsigned int visible_end,
                            unsigned int logical_end)
{
   if (visible_end < logical_end)
      state->flags |= ARGUS_PRP_SUPERVISION_TRUNCATED;
   else
      state->flags |= ARGUS_PRP_SUPERVISION_MALFORMED;
   state->flags &= ~ARGUS_PRP_SUPERVISION_VALID;
   state->status = ARGUS_PRP_SUPERVISION_PARSE_INVALID;
}


/*
 * Decode an EtherType 0x88fb supervision payload.  The regular Ethernet
 * parser has already classified a trailing RCT independently.  When that RCT
 * was fully validated, it supplies a hard end-of-supervision boundary so its
 * sequence and bytes can never be interpreted as TLVs.
 */
static void
ArgusParsePrpSupervision(struct ArgusModelerStruct *model,
                         const unsigned char *payload)
{
   struct ArgusPrpSupervisionPacketState *state;
   const unsigned char *frame;
   unsigned int capture_len, frame_len, visible_end, logical_end;
   unsigned int start, end, offset;

   if (model == NULL)
      return;

   state = &model->ArgusThisPrp.supervision;
   memset(state, 0, sizeof(*state));
   state->status = ARGUS_PRP_SUPERVISION_PARSE_INVALID;
   state->flags = ARGUS_PRP_SUPERVISION_PRESENT;

   if (model->ArgusThisEpHdr != NULL) {
      ArgusPrpSetClaim(state, state->reporter,
                       ARGUS_PRP_SUPERVISION_REPORTER,
                       (const unsigned char *)model->ArgusThisEpHdr->ether_shost);
   }

   if ((model->ArgusThisEpHdr == NULL) || (payload == NULL) ||
       (model->ArgusThisSnapEnd == NULL)) {
      state->flags |= ARGUS_PRP_SUPERVISION_TRUNCATED;
      return;
   }

   frame = (const unsigned char *)model->ArgusThisEpHdr;
   if (((unsigned char *)frame > model->ArgusThisSnapEnd) ||
       (payload < frame) || (payload > model->ArgusThisSnapEnd)) {
      state->flags |= ARGUS_PRP_SUPERVISION_TRUNCATED;
      return;
   }

   capture_len = (unsigned int)(model->ArgusThisSnapEnd - (unsigned char *)frame);
   frame_len = model->ArgusThisPrp.rct.frame_length;
   start = (unsigned int)(payload - frame);
   if ((frame_len == 0) || (start > frame_len) || (start > capture_len)) {
      state->flags |= ARGUS_PRP_SUPERVISION_TRUNCATED;
      return;
   }

   visible_end = (frame_len < capture_len) ? frame_len : capture_len;
   logical_end = frame_len;
   end = visible_end;

   /* A short capture remains a short observation even when the fields that
    * happened to be captured form complete TLVs. */
   if (visible_end < logical_end)
      state->flags |= ARGUS_PRP_SUPERVISION_TRUNCATED;

   if ((model->ArgusThisPrp.rct.status == ARGUS_PRP_RCT_VALID) &&
       (model->ArgusThisPrp.rct.offset >= start) &&
       (model->ArgusThisPrp.rct.offset <= visible_end)) {
      end = model->ArgusThisPrp.rct.offset;
      logical_end = end;
   }

   if (end < start) {
      ArgusPrpSetShortSupervision(state, end, logical_end);
      return;
   }

   offset = start;
   if ((end - offset) < 2) {
      ArgusPrpSetShortSupervision(state, end, logical_end);
      return;
   }

   {
      unsigned short path_version = EXTRACT_16BITS(frame + offset);

      state->path = (path_version >> 12) & 0x0F;
      state->version = path_version & 0x0FFF;
      if (!(state->flags & (ARGUS_PRP_SUPERVISION_MALFORMED |
                            ARGUS_PRP_SUPERVISION_TRUNCATED))) {
         state->flags |= ARGUS_PRP_SUPERVISION_VALID;
         state->status = ARGUS_PRP_SUPERVISION_PARSE_VALID;
      }
      offset += 2;
   }

   if (state->version > 0) {
      if ((end - offset) < 2) {
         ArgusPrpSetShortSupervision(state, end, logical_end);
         return;
      }
      state->sequence = EXTRACT_16BITS(frame + offset);
      state->flags |= ARGUS_PRP_SUPERVISION_HAS_SEQUENCE;
      offset += 2;
   }

   while (offset < end) {
      unsigned int remaining = end - offset;
      unsigned char type, length;
      const unsigned char *value;

      /* Zero-filled Ethernet padding may leave an odd byte after a complete
       * TLV.  It is not a malformed TLV list. */
      if (remaining < 2) {
         if (ArgusPrpBytesAreZero(frame + offset, remaining))
            state->flags |= ARGUS_PRP_SUPERVISION_PADDING;
         else
            ArgusPrpSetShortSupervision(state, end, logical_end);
         break;
      }

      type = frame[offset++];
      length = frame[offset++];

      if ((type == ARGUS_PRP_SUPERVISION_TLV_EOT) && (length == 0)) {
         state->flags |= ARGUS_PRP_SUPERVISION_EOT;
         if (offset < end)
            state->flags |= ARGUS_PRP_SUPERVISION_PADDING;
         break;
      }

      if (length > (end - offset)) {
         ArgusPrpSetShortSupervision(state, end, logical_end);
         break;
      }

      value = frame + offset;
      switch (type) {
         case ARGUS_PRP_SUPERVISION_NODE_DISCARD:
         case ARGUS_PRP_SUPERVISION_NODE_ACCEPT:
            if ((length != 6) && (length != 12)) {
               ArgusPrpSetMalformedSupervision(state);
            } else {
               if (state->node_mode == 0)
                  state->node_mode = type;
               else if (state->node_mode != type)
                  state->flags |= ARGUS_PRP_SUPERVISION_CLAIM_CONFLICT;

               ArgusPrpSetClaim(state, state->node_a,
                                ARGUS_PRP_SUPERVISION_NODE_A, value);
               if (length == 12)
                  ArgusPrpSetClaim(state, state->node_b,
                                   ARGUS_PRP_SUPERVISION_NODE_B, value + 6);
            }
            break;

         case ARGUS_PRP_SUPERVISION_TLV_REDBOX:
            if (length != 6)
               ArgusPrpSetMalformedSupervision(state);
            else
               ArgusPrpSetClaim(state, state->redbox,
                                ARGUS_PRP_SUPERVISION_REDBOX, value);
            break;

         case ARGUS_PRP_SUPERVISION_TLV_VDAN:
            if (length != 6)
               ArgusPrpSetMalformedSupervision(state);
            else
               ArgusPrpSetClaim(state, state->vdan,
                                ARGUS_PRP_SUPERVISION_VDAN, value);
            break;

         case ARGUS_PRP_SUPERVISION_TLV_EOT:
            /* EOT is specifically type 0 / length 0. */
            ArgusPrpSetMalformedSupervision(state);
            break;

         default:
            /* Unknown, bounded TLVs are intentionally skipped. */
            break;
      }

      offset += length;

      /* PRP-0 has no sequence number.  A RedBox or VDAN announcement ends
       * its TLV data, but a two-address node announcement can be followed by
       * a RedBox/VDAN TLV.  Only treat the remaining bytes after a node as
       * padding when they are actually all zero, so a valid follow-on claim
       * is not hidden by an early stop. */
      if ((state->version == 0) &&
          ((type == ARGUS_PRP_SUPERVISION_TLV_REDBOX) ||
           (type == ARGUS_PRP_SUPERVISION_TLV_VDAN)) && (length == 6)) {
         if (offset < end)
            state->flags |= ARGUS_PRP_SUPERVISION_PADDING;
         break;
      }

      if ((state->version == 0) &&
          (((type == ARGUS_PRP_SUPERVISION_NODE_DISCARD) ||
            (type == ARGUS_PRP_SUPERVISION_NODE_ACCEPT)) && (length == 12)) &&
          (offset < end) && ArgusPrpBytesAreZero(frame + offset, end - offset)) {
         if ((end - offset) >= 2) {
            state->flags |= ARGUS_PRP_SUPERVISION_EOT;
            offset += 2;
         }
         if (offset < end)
            state->flags |= ARGUS_PRP_SUPERVISION_PADDING;
         break;
      }
   }
}

int
ArgusProcessGreHdr (struct ArgusModelerStruct *model, struct ip *ip, int length)
{
   int retn, captured, iplen = length;
   int hlen = ArgusTunnelIPHeaderLength(model, ip, &iplen, &captured);
   if (!hlen || captured - hlen < 4)
      return 0;
   model->ArgusThisSnapEnd = (unsigned char *)ip + captured;
   if (ip->ip_v == 4)
      ArgusCreateIPv4Flow(model, ip);
   else if (!ArgusCreateIPv6Flow(model, (struct ip6_hdr *)ip))
      return 0;
   bcopy(model->ArgusThisFlow, model->ArgusThisGre->tflow, sizeof(*model->ArgusThisFlow));
   model->ArgusThisUpHdr = (unsigned char *)ip + hlen;
   model->ArgusThisLength = iplen - hlen;
   model->ArgusSnapLength = captured - hlen;
   retn = ArgusParseGre(model, ip, length);
   if (!retn) {
      model->ArgusThisUpHdr = (unsigned char *)ip;
      model->ArgusThisLength = iplen;
      model->ArgusSnapLength = captured;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusProcessGreHdr(%p, %p, %d) returning 0x%x\n", model, ip, length, retn);
#endif 

   return (retn);
}


int
ArgusProcessEtherHdr (struct ArgusModelerStruct *model, struct ether_header *ep, int length)
{
   int len = sizeof(struct ether_header);
   unsigned char *ptr;
   int retn = 0;

   /* Several real dispatch call sites (ArgusSource.c) do not consistently verify
    * length >= sizeof(struct ether_header) before calling this function -- confirm here,
    * defensively, before reading ep->ether_type below. */
   ArgusResetPrpPacketState(model);

   if (!STRUCTCAPTURED(model, *ep))
      return (retn);

   ArgusParsePrpRct(model, ep, length);

   length -= len;
   model->ArgusThisEpHdr           = ep;
   model->ArgusThisUpHdr           = (unsigned char *) (ep + 1);
   model->ArgusThisLength         -= len;
   model->ArgusSnapLength         -= len;

   model->ArgusThisIpHdr           = NULL;

   model->ArgusThisEncaps |= ARGUS_ENCAPS_ETHER;

   if ((retn = ntohs(ep->ether_type)) < ETHERMTU) {    /* 802.3 Encapsulation */
      struct argus_llc *llc = NULL;
      unsigned short ether_type = 0;

      ptr = (unsigned char *) ep;
      /* ISL magic-number check reads 5 bytes (ptr[0..4]) -- confirm they are actually
       * captured before reading, rather than trusting the Ethernet header length alone. */
      if (BYTESCAPTURED(model, *ptr, 5) &&
          ptr[0] == 0x01 && ptr[1] == 0x00 &&
          ptr[2] == 0x0C && ptr[3] == 0x00 && ptr[4] == 0x00) {
          return (ArgusProcessISLHdr (model, ep, length));
      }

      ptr = (unsigned char *) model->ArgusThisUpHdr;
      llc = (struct argus_llc *) ptr;

      /* Check that the full struct argus_llc is captured, not just 3 bytes -- the
       * bcopy() below copies sizeof(struct argus_llc) (8 bytes), and later code reads
       * fields (e.g. llc->ethertype) at offsets beyond byte 3. */
      if (STRUCTCAPTURED(model,*llc) && ((llc = model->ArgusThisLLC) != NULL)) {
         model->ArgusThisEncaps |= ARGUS_ENCAPS_LLC;

         bcopy((char *) ptr, (char *) llc, sizeof (struct argus_llc));

#define ARGUS_IPX_TAG         100

         if (llc->ssap == LLCSAP_GLOBAL && llc->dsap == LLCSAP_GLOBAL) {
            model->ArgusThisNetworkFlowType = ARGUS_IPX_TAG;
            retn = ARGUS_IPX_TAG;
            return (retn);
         }

         if ((((u_char *)ep)[0] == 0xf0) && (((u_char *)ep)[1] == 0xf0))
            return (ArgusProcessNetbeuiHdr (model, ep, length));

         if ((llc->ssap == LLCSAP_ISONS) && (llc->dsap == LLCSAP_ISONS) && (llc->llcui == LLC_UI))
            return(ArgusProcessIsoclnsHdr(model, (struct ether_header *)ptr, length));

         if ((llc->ssap == LLCSAP_SNAP) && (llc->dsap == LLCSAP_SNAP)) {
            if (llc->llcui == LLC_UI) {
               ((unsigned char *)&ether_type)[0] = ((unsigned char *)&llc->ethertype)[0];
               ((unsigned char *)&ether_type)[1] = ((unsigned char *)&llc->ethertype)[1];

               retn = ntohs(ether_type);
               model->ArgusThisNetworkFlowType = retn;
               model->ArgusThisLength -= sizeof(struct argus_llc);
               model->ArgusSnapLength -= sizeof(struct argus_llc);
               model->ArgusThisUpHdr = (ptr + sizeof(struct argus_llc));
            }

         } else {
            if ((llc->llcu & LLC_U_FMT) == LLC_U_FMT) {
               model->ArgusThisUpHdr  += 3;
               model->ArgusThisLength -= 3;
               model->ArgusSnapLength -= 3;

               if ((llc->llcu & ~LLC_U_POLL) == LLC_XID) {
                  if (*model->ArgusThisUpHdr == LLC_XID_FI) {
                     model->ArgusThisUpHdr  += 3;
                     model->ArgusThisLength -= 3;
                     model->ArgusSnapLength -= 3;
                  }
               }
            } else {
               model->ArgusThisUpHdr  += 4;
               model->ArgusThisLength -= 4;
               model->ArgusSnapLength -= 4;
            }
         }
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusProcessEtherHdr(%p, %d) returning 0x%x\n", ep, length, retn);
#endif 

   return (retn);
}


#include <argus/ieee802_11.h>

extern int ArgusExtract802_11HeaderLength(u_int16_t);


int
ArgusProcess80211Hdr (struct ArgusModelerStruct *model, char *p, int length)
{
   int retn = 0, hdrlen;

   u_int16_t fc;

   /* EXTRACT_LE_16BITS(p) below reads the 2-byte frame-control field -- confirm it is
    * actually captured before reading, rather than trusting the caller's length
    * accounting alone (see F-13 in security-review/findings-log.md). */
   if (!BYTESCAPTURED(model, *p, 2))
      return (retn);

   fc = EXTRACT_LE_16BITS(p);
   hdrlen = ArgusExtract802_11HeaderLength(fc);

   switch (FC_TYPE(fc)) {
      case T_MGMT:
      case T_CTRL:
         break;

      case T_DATA: {
         if (!(DATA_FRAME_IS_NULL(FC_SUBTYPE(fc)))) {
            if (model->ArgusSrc->ArgusThisRadioTap.flags & IEEE80211_RADIOTAP_F_DATAPAD)
               hdrlen = ((hdrlen + 3) / 4) * 4;

            if (hdrlen > 0 && hdrlen <= ArgusAvailableBytes(model, (const unsigned char *)p) && !FC_WEP(fc)) {
               model->ArgusThisUpHdr += hdrlen;
               model->ArgusThisLength -= hdrlen;
               model->ArgusSnapLength -= hdrlen;
               retn = ArgusProcessLLCHdr(model, p + hdrlen, length - hdrlen);
            }
         }
         break;
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusProcess80211Hdr(%p, %p, %d) returning 0x%x\n", model, p, length, retn);
#endif 

   return(retn);
}


int
ArgusProcessLLCHdr (struct ArgusModelerStruct *model, char *p, int length)
{
   int retn = 0;
   struct argus_llc *llc = NULL;
   unsigned short ether_type = 0;
   unsigned char *ptr = (unsigned char *) p;
/*
   ptr = (unsigned char *) model->ArgusThisUpHdr;
*/
   llc = (struct argus_llc *) ptr;

   /* Check that the full struct argus_llc is captured, not just 3 bytes -- the bcopy()
    * below copies sizeof(struct argus_llc) (8 bytes), and later code reads fields (e.g.
    * llc->ethertype) at offsets beyond byte 3. */
   if (STRUCTCAPTURED(model,*llc)) {
      model->ArgusThisEncaps |= ARGUS_ENCAPS_LLC;

      llc = model->ArgusThisLLC;
      bcopy((char *) ptr, (char *) llc, sizeof (struct argus_llc));

#define ARGUS_IPX_TAG         100

      if (llc->ssap == LLCSAP_GLOBAL && llc->dsap == LLCSAP_GLOBAL) {
         model->ArgusThisNetworkFlowType = ARGUS_IPX_TAG;
         return (retn);
      }

      if ((((u_char *)p)[0] == 0xf0) && (((u_char *)p)[1] == 0xf0))
         return (ArgusProcessNetbeuiHdr (model, (struct ether_header *)p, length));

      if ((llc->ssap == LLCSAP_ISONS) && (llc->dsap == LLCSAP_ISONS) && (llc->llcui == LLC_UI))
         return(ArgusProcessIsoclnsHdr(model, (struct ether_header *)ptr, length));

      if ((llc->ssap == LLCSAP_SNAP) && (llc->dsap == LLCSAP_SNAP)) {
         if (llc->llcui == LLC_UI) {
            ((unsigned char *)&ether_type)[0] = ((unsigned char *)&llc->ethertype)[0];
            ((unsigned char *)&ether_type)[1] = ((unsigned char *)&llc->ethertype)[1];

            retn = ntohs(ether_type);

            model->ArgusThisLength -= sizeof(struct argus_llc);
            model->ArgusSnapLength -= sizeof(struct argus_llc);
            model->ArgusThisUpHdr = (ptr + sizeof(struct argus_llc));
         }

      } else {
         if ((llc->llcu & LLC_U_FMT) == LLC_U_FMT) {
            model->ArgusThisUpHdr  += 3;
            model->ArgusThisLength -= 3;
            model->ArgusSnapLength -= 3;

            if ((llc->llcu & ~LLC_U_POLL) == LLC_XID) {
               if (*model->ArgusThisUpHdr == LLC_XID_FI) {
                  model->ArgusThisUpHdr  += 3;
                  model->ArgusThisLength -= 3;
                  model->ArgusSnapLength -= 3;
               }
            }

         } else {
            model->ArgusThisUpHdr  += 4;
            model->ArgusThisLength -= 4;
            model->ArgusSnapLength -= 4;
         }
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusProcessLLCHdr(%p, %p, %d) returning 0x%x\n", model, p, length, retn);
#endif 

   return(retn);
}


int
ArgusProcessPPPHdr (struct ArgusModelerStruct *model, char *p, int length)
{
   u_int proto = 0;
   int retn = 0, hdr_len = 0;

   /* Bug found during Tier 1b verification (same class as the ArgusProcessPPPoEHdr
    * F-22b fix): `length >= PPP_HDRLEN` only checks the packet's declared/remaining
    * length, not the actual number of captured bytes -- confirm the captured buffer
    * covers at least PPP_HDRLEN + 1 bytes (matching the minimum this function
    * unconditionally reads via EXTRACT_16BITS(p) and the *p dereference below). */
   if ((length >= PPP_HDRLEN) && BYTESCAPTURED(model, *p, PPP_HDRLEN + 1)) {
      model->ArgusThisEncaps |= ARGUS_ENCAPS_PPP;
      switch (EXTRACT_16BITS(p)) {
         case (PPP_WITHDIRECTION_IN  << 8 | PPP_CONTROL):
            p += 2;
            length -= 2;
            hdr_len += 2;
            break;
        case (PPP_WITHDIRECTION_OUT << 8 | PPP_CONTROL):
            p += 2;
            length -= 2;
            hdr_len += 2;
            break;
        case (PPP_ADDRESS << 8 | PPP_CONTROL):
            p += 2;                     /* ACFC not used */
            length -= 2;
            hdr_len += 2;
            break;

        default:
            break;
      }

      /* p's offset has grown by up to 2 bytes in the switch above -- re-check
       * before dereferencing *p / EXTRACT_16BITS(p) below. */
      if (!BYTESCAPTURED(model, *p, 2))
         return (retn);

      if (*p % 2) {
         proto = *p;
         p++;
         length--;
         hdr_len++;
      } else {
         proto = EXTRACT_16BITS(p);
         p += 2;                     /* ACFC not used */
         length -= 2;
         hdr_len += 2;
      }

      switch (proto) {
         case PPP_IP:
            model->ArgusThisNetworkFlowType = PPP_IP;
            retn = ETHERTYPE_IP;
            break;

         case PPP_IPV6:
            model->ArgusThisNetworkFlowType = PPP_IPV6;
            retn = ETHERTYPE_IPV6;
            break;

         case PPP_OSI:
         case PPP_NS:
         case PPP_DECNET:
         case PPP_APPLE:
         case PPP_IPX:
         case PPP_VJC:
         case PPP_VJNC:
         case PPP_BRPDU:
         case PPP_STII:
         case PPP_VINES:

         case PPP_MPLS_UCAST:
         case PPP_MPLS_MCAST:

         case PPP_COMP:
         case PPP_HELLO:
         case PPP_LUXCOM:
         case PPP_SNS:
         case PPP_IPCP:
         case PPP_OSICP:
         case PPP_NSCP:
         case PPP_DECNETCP:
         case PPP_APPLECP:
         case PPP_IPXCP:
         case PPP_STIICP:
         case PPP_VINESCP:
         case PPP_IPV6CP:
         case PPP_CCP:
            break;

         case PPP_LCP:
         case PPP_PAP:
         case PPP_LQM:
         case PPP_CHAP:
         case PPP_BACP:
         case PPP_BAP:
         case PPP_MP:
            break;
      }

      model->ArgusThisUpHdr  += hdr_len;
      model->ArgusThisLength -= hdr_len;
      model->ArgusSnapLength -= hdr_len;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusProcessPPPHdr(%p, %p, %d) returning %d\n", model, p, length, retn);
#endif 
   return (retn);
}


#define PPPOE_HDRLEN    6

int
ArgusProcessPPPoEHdr (struct ArgusModelerStruct *model, char *p, int length)
{
   const u_char *pload;
   int retn = 0, hdr_len = PPPOE_HDRLEN;
   u_int proto;

   model->ArgusThisEncaps |= ARGUS_ENCAPS_ETHER | ARGUS_ENCAPS_PPP;

   /* PPPoE LENGTH covers the PPP protocol field and data, excluding Ethernet padding. */
   int available = ArgusAvailableBytes(model, (unsigned char *)p);
   if (available < PPPOE_HDRLEN || length < PPPOE_HDRLEN)
      return (retn);

   if ((unsigned char)p[0] == 0x11 && p[1] == 0) {
      int payload = EXTRACT_16BITS(p + 4);
      if (payload < 1 || payload > length - PPPOE_HDRLEN ||
          payload > model->ArgusThisLength - PPPOE_HDRLEN) return 0;
      model->ArgusThisLength = PPPOE_HDRLEN + payload;
      model->ArgusSnapLength = (available < model->ArgusThisLength) ? available : model->ArgusThisLength;
      model->ArgusThisSnapEnd = (u_char *)p + model->ArgusSnapLength;
      pload = (const u_char *)p + PPPOE_HDRLEN;
      if (model->ArgusSnapLength < PPPOE_HDRLEN + 1)
         return (retn);
      if (*pload % 2) {
         proto = *pload;             /* PFC is used */
         hdr_len++;
      } else {
         if (model->ArgusSnapLength < PPPOE_HDRLEN + 2) return 0;
         proto = EXTRACT_16BITS(pload);
         hdr_len += 2;
      }
      switch (proto) {
         case PPP_IP:
            model->ArgusThisNetworkFlowType = PPP_IP;
            retn = ETHERTYPE_IP;
            break;

         case PPP_IPV6:
            model->ArgusThisNetworkFlowType = PPP_IPV6;
            retn = ETHERTYPE_IPV6;
            break;

         case PPP_OSI:
         case PPP_NS:
         case PPP_DECNET:
         case PPP_APPLE:
         case PPP_IPX:
         case PPP_VJC:
         case PPP_VJNC:
         case PPP_BRPDU:
         case PPP_STII:
         case PPP_VINES:

         case PPP_MPLS_UCAST:
         case PPP_MPLS_MCAST:

         case PPP_COMP:
         case PPP_HELLO:
         case PPP_LUXCOM:
         case PPP_SNS:
         case PPP_IPCP:
         case PPP_OSICP:
         case PPP_NSCP:
         case PPP_DECNETCP:
         case PPP_APPLECP:
         case PPP_IPXCP:
         case PPP_STIICP:
         case PPP_VINESCP:
         case PPP_IPV6CP:
         case PPP_CCP:
         case PPP_LCP:
         case PPP_PAP:
         case PPP_LQM:
         case PPP_CHAP:
         case PPP_BACP:
         case PPP_BAP:
         case PPP_MP:
            break;
      }
      model->ArgusThisUpHdr  += hdr_len;
      model->ArgusThisLength -= hdr_len;
      model->ArgusSnapLength -= hdr_len;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusProcessPPPoEHdr(%p, %p, %d) returning %d\n", model, p, length, retn);
#endif 
   return (retn);
}

#define UDT2_DATA_PACKET        0x00
#define UDT2_CONTROL_PACKET     0x80
#define UDT2_PACKET_MASK        0x80

#define UDT2_HANDSHAKE          0x00
#define UDT2_KEEPALIVE          0x01
#define UDT2_ACK                0x02
#define UDT2_NACK               0x03
#define UDT2_ACK2               0x06

int
ArgusProcessUDToEHdr (struct ArgusModelerStruct *model, char *p, int length)
{
   int retn = 0;

   model->ArgusThisEncaps |= ARGUS_ENCAPS_UDT;
   model->ArgusThisUpHdr  += 2;
   model->ArgusThisLength -= 2;
   model->ArgusSnapLength -= 2;

#ifdef ARGUSDEBUG
   p += 2;  //  add 2 byte pad
   ArgusDebug (8, "ArgusProcessUDToEHdr(%p, %p, %d) returning %d\n", model, p, length, retn);
#endif
   return (retn);
}


/* Anchor the capture timeline to one monotonic clock reading per model.
 * Processing time and oversleep count toward subsequent packet deadlines.
 * The capture time may alias ArgusGlobalTime, which advances during gaps. */
static void
ArgusPaceReplay(struct ArgusModelerStruct *model, const struct timeval *tvp)
{
   if (!tvp || !model->ArgusSrc->ArgusReadingOffLine)
      return;

   const double speed = getArgusRealTime(model->ArgusSrc);
   if (speed <= 0 || !isfinite(speed))
      return;

#if defined(ARGUS_NANOSECONDS)
   const int64_t ticks_per_sec = 1000000000;
#else
   const int64_t ticks_per_sec = 1000000;
#endif
   const double ticks_per_ns = speed * ticks_per_sec / 1e9;
   const struct timeval packet = *tvp;
   const int64_t target = model->ArgusReplayStartNs ?
                          ArgusTimeDiff(&model->ArgusReplayOrigin, &packet) : 0;

   while (!ArgusShutDownFlag) {
      struct timespec now;
      if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) {
         ArgusLog(LOG_ERR, "ArgusPaceReplay: clock_gettime: %s", strerror(errno));
         break;
      }
      int64_t ns = (int64_t)now.tv_sec * 1000000000 + now.tv_nsec;
      if (!model->ArgusReplayStartNs) {
         model->ArgusReplayOrigin = packet;
         model->ArgusReplayStartNs = ns;
         break;
      }

      double elapsed = (ns - model->ArgusReplayStartNs) * ticks_per_ns;
      if (elapsed >= target)
         break;

      /* Service status/expiry queues and check shutdown during long gaps. */
      int64_t ticks = (int64_t)elapsed;
      int64_t fraction = model->ArgusReplayOrigin.tv_usec + ticks % ticks_per_sec;
      model->ArgusGlobalTime.tv_sec = model->ArgusReplayOrigin.tv_sec +
                                      ticks / ticks_per_sec + fraction / ticks_per_sec;
      model->ArgusGlobalTime.tv_usec = fraction % ticks_per_sec;
      if (ArgusUpdateTime(model)) {
         ArgusQueueManager(model);
         ArgusModelerStats(model);
#if !defined(ARGUS_THREADS)
         ArgusOutputProcess(ArgusOutputTask);
#endif
      }

      double remaining = (target - elapsed) / ticks_per_ns;
      struct timespec pause = {0, (long)ceil(fmin(remaining, 100000000.0))};
      if (nanosleep(&pause, NULL) < 0 && errno != EINTR) {
         ArgusLog(LOG_ERR, "ArgusPaceReplay: nanosleep: %s", strerror(errno));
         break;
      }
   }
   model->ArgusGlobalTime = packet;
}

int ArgusProcessLcpPacket (struct ArgusSourceStruct *, struct lcp_hdr *, int, struct timeval *);

int
ArgusProcessLcpPacket (struct ArgusSourceStruct *src, struct lcp_hdr *lcp, int length, struct timeval *tvp)
{
   struct ArgusModelerStruct *model = src->ArgusModel;
   struct ArgusSystemFlow *tflow = NULL;
   struct ArgusFlowStruct *flow;
   int retn = 0, status = 0;

   model->ArgusTotalPacket++;
   ArgusPaceReplay(model, tvp);
   ArgusResetPrpPacketState(model);
   model->ArgusThisPacket = (unsigned char *)lcp;
   model->ArgusThisEncapsLength = 0;
   model->state &= ~ARGUS_DIRECTION;

   if (!(length) && !(tvp) && !(lcp))
      ArgusModelerCleanUp (model);
   else {
      if ((tflow = ArgusCreateLcpFlow(model, lcp)) != NULL) {
         ArgusCreateFlowKey(model, tflow, model->hstruct);

         if ((flow = ArgusFindFlow (model, model->hstruct)) == NULL) {
            if ((flow = ArgusNewFlow(model, model->ArgusThisFlow, model->hstruct, model->ArgusStatusQueue)) != NULL) {
               if (getArgusControlMonitor(model))
                  flow->userlen = ARGUS_MAXSNAPLEN;
               status = ARGUS_START;  
            }

         } else
            status = ARGUS_STATUS; 

         if (flow != NULL) {
            switch (lcp->code) {
               case PPP_LCP_CONF_REQ:
                  break;
               case PPP_LCP_CONF_ACK:
                  break;
               case PPP_LCP_CONF_NACK:
                  break;
               case PPP_LCP_CONF_REJ:
                  break;
               case PPP_LCP_TERM_REQ:
                  break;
               case PPP_LCP_TERM_ACK:
                  break;
               case PPP_LCP_CODE_REJ:
                  break;
               case PPP_LCP_PROTO_REJ:
                  break;
               case PPP_LCP_ECHO_REQ:
                  break;
               case PPP_LCP_ECHO_REPLY:
                  break;
               case PPP_LCP_DISCARD:
                  break;
            }
            ArgusUpdateFlow (model, flow, status, 1);
         }
      }
   }

   if (ArgusUpdateTime (model)) {
      ArgusQueueManager(model); 
#if !defined(ARGUS_THREADS)
      ArgusOutputProcess(ArgusOutputTask); 
#endif
   }

#ifdef ARGUSDEBUG
   ArgusDebug (5, "ArgusProcessLcpPacket(%p, %p, %d, %p) returning %d\n", model, lcp, length, tvp, retn);
#endif 
   return (retn);
}


/* Attached fragments stay on the parent's queue. Orphans follow the ordinary
 * status/timeout queues, including when new observations arrive after a report. */
static int
ArgusOnParentFragmentQueue(const struct ArgusFlowStruct *flow)
{
   const struct ArgusNetworkStruct *net = &flow->canon.net;
   if (net->hdr.subtype != ARGUS_NETWORK_SUBTYPE_FRAG || !net->net_union.frag.parent)
      return 0;
   return flow->qhdr.queue == &net->net_union.frag.parent->frag;
}

int
ArgusProcessPacket (struct ArgusSourceStruct *src, char *p, int length, struct timeval *tvp, int type)
{
   struct ArgusModelerStruct *model = src->ArgusModel;
   struct ArgusSystemFlow *tflow = NULL;
   struct ArgusFlowStruct *flow = NULL;
   char *ptr = p;
   int retn = 0;

   model->ArgusTotalPacket++;
   ArgusResetPrpPacketState(model);

   if (model->ArgusSrc->sNflag >= model->ArgusTotalPacket)
      return (retn);

   model->ArgusThisInterface = src->ArgusThisIndex;
   model->ArgusThisStats = NULL;
   model->ArgusThisEpHdr = NULL;
   model->ArgusThisIpHdr = NULL;
   model->ArgusThisMplsLabelIndex = 0;
   model->ArgusThisNetworkFlowType = 0;
   model->ArgusThisPacket8021QEncaps = 0;
   model->ArgusInProtocol = 1;

   ArgusPaceReplay(model, tvp);

   if (!(length) && !(tvp) && !(p) && !(ArgusShutDownFlag))
      ArgusModelerCleanUp (model); 
   else {
      model->ArgusThisUpHdr = (unsigned char *)p;
      model->ArgusThisBytes = length;

      while (type > 0) {
         if (type < 512) {
            if (ArgusDumpTask->ppc && (ArgusDumpTask->ppc[type]))
               model->ArgusMatchProtocol++;
	 }
         if ((type = ArgusProcessPacketHdrs (model, ptr, model->ArgusThisLength, type)) >= 0)
            ptr = (char *)model->ArgusThisUpHdr;
      }

      model->ArgusThisPacket = (unsigned char *) p;
      model->ArgusThisEncapsLength = 0;
      if (ptr >= p && (unsigned char *)ptr <= model->ArgusThisSnapEnd && ptr - p <= length)
         model->ArgusThisEncapsLength = ptr - p;

      if (model->ArgusThisEpHdr)
         ptr = (char *)model->ArgusThisEpHdr;

      if ((tflow = ArgusCreateFlow(model, ptr, length)) != NULL) {
         ArgusCreateFlowKey(model, tflow, model->hstruct);

         if ((flow = ArgusFindFlow (model, model->hstruct)) != NULL) {
            struct ArgusQueueStruct *queue;

            if (ArgusDeDup != 0) {
               if (ArgusFlowPacketDuplicate(model, flow))
                  return (retn);
            }

            if ((queue = flow->qhdr.queue) != NULL) {
               model->ArgusTotalCacheHits++;
               if (queue == model->ArgusStatusQueue) {
                  if (ArgusCheckTimeout(model, &flow->qhdr.qtime, &model->ArgusGlobalTime, getArgusFarReportInterval(model))) {
                     ArgusProcessQueueTimeout (model, model->ArgusStatusQueue, INT_MAX, 0);
                     ArgusRemoveFromQueue(flow->qhdr.queue, &flow->qhdr, ARGUS_LOCK);
                     ArgusPushQueue(model->ArgusStatusQueue, &flow->qhdr, ARGUS_LOCK);
                     queue->reclaim++;
                  }
 
               } else if (!ArgusOnParentFragmentQueue(flow)) {
                  ArgusRemoveFromQueue(queue, &flow->qhdr, ARGUS_LOCK);
                  ArgusPushQueue(model->ArgusStatusQueue, &flow->qhdr, ARGUS_LOCK);
               }

               if ((flow->qhdr.lasttime.tv_sec  < model->ArgusGlobalTime.tv_sec) ||
                  ((flow->qhdr.lasttime.tv_sec == model->ArgusGlobalTime.tv_sec) &&
                   (flow->qhdr.lasttime.tv_usec < model->ArgusGlobalTime.tv_usec))) {

                  flow->qhdr.lasttime.tv_sec  = model->ArgusGlobalTime.tv_sec;
                  flow->qhdr.lasttime.tv_usec = model->ArgusGlobalTime.tv_usec;
               }

               ArgusUpdateFlow (model, flow, ARGUS_STATUS, 1);

            } else {
               ArgusPushQueue(model->ArgusStatusQueue, &flow->qhdr, ARGUS_LOCK);
               ArgusUpdateFlow(model, flow, ARGUS_STATUS, 1);
            }

         } else {
            if ((flow = ArgusNewFlow(model, model->ArgusThisFlow, model->hstruct, model->ArgusStatusQueue)) != NULL)
               ArgusUpdateFlow (model, flow, ARGUS_START, 1);
         }
      }
      if (flow == NULL)
         retn = 1;
   }

   if (ArgusUpdateTime (model)) {
      ArgusQueueManager (model);
#if !defined(ARGUS_THREADS)
      ArgusOutputProcess(ArgusOutputTask);
#endif
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusProcessPacket(%p, %p, %d, %p, %d) returning %d\n", model, p, length, tvp, type, retn);
#endif 
   return (retn);
}

int
ArgusProcessIpPacket (struct ArgusModelerStruct *model, struct ip *ip, int length, struct timeval *tvp)
{
   struct ArgusSystemFlow *tflow = NULL;
   struct ArgusFlowStruct *flow = NULL;
   char *ptr = (char *)ip;

   int retn = 0, pass = 0, type = ETHERTYPE_IP; 

   model->ArgusTotalPacket++;
   ArgusResetPrpPacketState(model);
   model->ArgusThisInterface = model->ArgusSrc->ArgusThisIndex;
   model->ArgusThisStats = NULL;
   model->ArgusThisEpHdr = NULL;
   model->ArgusThisIpHdr = NULL;
   model->ArgusThisUpHdr = (unsigned char *)ip;
   model->ArgusThisPacket = (unsigned char *)ip;
   model->ArgusThisEncapsLength = 0;
   model->ArgusThisMplsLabelIndex = 0;
   model->ArgusThisNetworkFlowType = 0;
   model->ArgusThisPacket8021QEncaps = 0;
   model->ArgusInProtocol = 1;

   while (type > 0)
      if ((type = ArgusProcessPacketHdrs (model, ptr, model->ArgusThisLength, type)) >= 0)
         ptr = (char *)model->ArgusThisUpHdr;

   ip = model->ArgusThisIpHdr;

   if (model->ArgusSrc->sNflag >= model->ArgusTotalPacket)
      return (retn);

   ArgusPaceReplay(model, tvp);
   model->state &= ~ARGUS_DIRECTION;

   if (!(length) && !(tvp) && !(ip))
      ArgusModelerCleanUp (model); 

   if (ip == NULL)
      return (retn);

   else {
      if (ip->ip_v == 4) {
         model->ArgusThisNetworkFlowType = ETHERTYPE_IP;
         pass = STRUCTCAPTURED(model,*ip);
      } else {
         struct ip6_hdr *ipv6 = (struct ip6_hdr *) ip;
         model->ArgusThisNetworkFlowType = ETHERTYPE_IPV6;
         pass = STRUCTCAPTURED(model,*ipv6);
      }

      model->ArgusThisBytes = length;

      if (pass) {
         if ((tflow = ArgusCreateFlow(model, ip, length)) != NULL) {
            ArgusCreateFlowKey (model, tflow, model->hstruct);
            if ((flow = ArgusFindFlow (model, model->hstruct)) != NULL) {
               struct ArgusQueueStruct *queue;

               if ((queue = flow->qhdr.queue) != NULL) {
                  model->ArgusTotalCacheHits++;

                  if ((queue = flow->qhdr.queue) == model->ArgusStatusQueue) {
                     if (ArgusCheckTimeout(model, &flow->qhdr.qtime, &model->ArgusGlobalTime, getArgusFarReportInterval(model))) {
                        if (!ArgusOldestStatusEntry(queue, flow))
                           ArgusProcessQueueTimeout (model, model->ArgusStatusQueue, INT_MAX, 0);
                        if (!(flow->status & ARGUS_RECORD_WRITTEN))
                           ArgusSendFlowRecord (model, flow, flow->status);
                        ArgusRemoveFromQueue(flow->qhdr.queue, &flow->qhdr, ARGUS_LOCK);
                        ArgusPushQueue(model->ArgusStatusQueue, &flow->qhdr, ARGUS_LOCK);
                        queue->reclaim++;

                     }

                  } else if (!ArgusOnParentFragmentQueue(flow)) {
                     ArgusRemoveFromQueue(queue, &flow->qhdr, ARGUS_LOCK);
                     ArgusPushQueue(model->ArgusStatusQueue, &flow->qhdr, ARGUS_LOCK);
                  }

                  if ((flow->qhdr.lasttime.tv_sec  < model->ArgusGlobalTime.tv_sec) ||
                     ((flow->qhdr.lasttime.tv_sec == model->ArgusGlobalTime.tv_sec) &&
                      (flow->qhdr.lasttime.tv_usec < model->ArgusGlobalTime.tv_usec))) {

                     flow->qhdr.lasttime.tv_sec  = model->ArgusGlobalTime.tv_sec;
                     flow->qhdr.lasttime.tv_usec = model->ArgusGlobalTime.tv_usec;
                  }

                  ArgusUpdateFlow (model, flow, ARGUS_STATUS, 1);

               } else {
                  ArgusPushQueue(model->ArgusStatusQueue, &flow->qhdr, ARGUS_LOCK);
                  ArgusUpdateFlow(model, flow, ARGUS_STATUS, 1);
               }

            } else {
               if ((flow = ArgusNewFlow(model, model->ArgusThisFlow, model->hstruct, model->ArgusStatusQueue)) != NULL)
                  ArgusUpdateFlow (model, flow, ARGUS_START, 1);
            }
         }
      }
      if (flow == NULL)
         retn = 1;
   }

   if (ArgusUpdateTime (model)) { 
      ArgusQueueManager (model); 
#if !defined(ARGUS_THREADS)
      ArgusOutputProcess(ArgusOutputTask); 
#endif
   }

#ifdef ARGUSDEBUG
   ArgusDebug (5, "ArgusProcessIpPacket(%p, %d, %p) returning %d\n", ip, length, tvp, retn);
#endif 

   return (retn);
}

int
ArgusProcessEtherPacket (struct ArgusModelerStruct *model, struct ether_header *ep, int length, struct timeval *tvp)
{
   struct ArgusSystemFlow *tflow = NULL;
   struct ArgusFlowStruct *flow = NULL;
   int retn = 0, type;

   char *ptr = (char *)ep;

   model->ArgusTotalPacket++;
   ArgusResetPrpPacketState(model);
   model->ArgusThisPacket = (unsigned char *)ep;
   model->ArgusThisEncapsLength = 0;

   if (model->ArgusSrc->sNflag >= model->ArgusTotalPacket)
      return (retn);

   ArgusPaceReplay(model, tvp);
   model->state &= ~ARGUS_DIRECTION;

   if (!(length) && !(tvp) && !(ep))
      ArgusModelerCleanUp (model); 

   else {
      if (STRUCTCAPTURED(model,*ep)) {
         type = ARGUS_ETHER_HDR;
         model->ArgusThisBytes = length;

         while (type) {
            type = ArgusProcessPacketHdrs (model, ptr, model->ArgusThisLength, type);
            ptr = (char *)model->ArgusThisUpHdr;
         }

         if ((tflow = ArgusCreateFlow(model, model->ArgusThisEpHdr, length)) != NULL) {
            ArgusCreateFlowKey(model, tflow, model->hstruct);
            if ((flow = ArgusFindFlow (model, model->hstruct)) != NULL) {
               struct ArgusQueueStruct *queue;

               if ((queue = flow->qhdr.queue) != NULL) {
                  model->ArgusTotalCacheHits++;
                  if ((queue = flow->qhdr.queue) == model->ArgusStatusQueue) {
                     if (ArgusCheckTimeout(model, &flow->qhdr.qtime,  &model->ArgusGlobalTime, getArgusFarReportInterval(model))) {
                        if (!ArgusOldestStatusEntry(queue, flow))
                           ArgusProcessQueueTimeout (model, model->ArgusStatusQueue, INT_MAX, 0);
                        if (!(flow->status & ARGUS_RECORD_WRITTEN))
                           ArgusSendFlowRecord (model, flow, flow->status);
                        ArgusRemoveFromQueue(flow->qhdr.queue, &flow->qhdr, ARGUS_LOCK);
                        ArgusPushQueue(model->ArgusStatusQueue, &flow->qhdr, ARGUS_LOCK);
                        queue->reclaim++;
                     }
 
                  } else if (!ArgusOnParentFragmentQueue(flow)) {
                     ArgusRemoveFromQueue(queue, &flow->qhdr, ARGUS_LOCK);
                     ArgusPushQueue(model->ArgusStatusQueue, &flow->qhdr, ARGUS_LOCK);
                  }

                  if ((flow->qhdr.lasttime.tv_sec  < model->ArgusGlobalTime.tv_sec) ||
                     ((flow->qhdr.lasttime.tv_sec == model->ArgusGlobalTime.tv_sec) &&
                      (flow->qhdr.lasttime.tv_usec < model->ArgusGlobalTime.tv_usec))) {

                     flow->qhdr.lasttime.tv_sec  = model->ArgusGlobalTime.tv_sec;
                     flow->qhdr.lasttime.tv_usec = model->ArgusGlobalTime.tv_usec;
                  }

                  ArgusUpdateFlow (model, flow, ARGUS_STATUS, 1);

               } else {
                  ArgusPushQueue(model->ArgusStatusQueue, &flow->qhdr, ARGUS_LOCK);
                  ArgusUpdateFlow(model, flow, ARGUS_STATUS, 1);
               }

            } else {
               if ((flow = ArgusNewFlow(model, model->ArgusThisFlow, model->hstruct, model->ArgusStatusQueue)) != NULL)
                  ArgusUpdateFlow (model, flow, ARGUS_START, 1);
            }
         }
      }
      if (flow == NULL)
         retn = 1;
   }

   if (ArgusUpdateTime (model)) {
      ArgusQueueManager (model);
#if !defined(ARGUS_THREADS)
      ArgusOutputProcess(ArgusOutputTask);
#endif
   }

#ifdef ARGUSDEBUG
   ArgusDebug (5, "ArgusProcessEtherPacket(%p, %d, %p) returning %d\n", ep, length, tvp, retn);
#endif 

   return (retn);
}


void *
ArgusCreateFlow (struct ArgusModelerStruct *model, void *ptr, int length)
{
   void *retn = model->ArgusThisFlow;
   struct ether_header *ep = ptr;
   unsigned int keys = model->ArgusFlowKey;
   unsigned int index = 0;
   int i;

   model->state &= ~ARGUS_DIRECTION;
   memset (model->ArgusThisFlow, 0, sizeof(*model->ArgusThisFlow));

   for (i = 0; (keys && (i < ARGUS_FLOW_KEYS)); i++) {
      index = 0x01 << i;
      if (keys & index) {
         switch (index) {
            case ARGUS_FLOW_KEY_CLASSIC5TUPLE:
            case ARGUS_FLOW_KEY_LAYER_3_MATRIX:
               switch (model->ArgusThisNetworkFlowType & 0xFFFF) {
                  case ETHERTYPE_IP: {
                     retn = ArgusCreateIPv4Flow (model, (struct ip *)model->ArgusThisIpHdr);
                     return (retn);
                  }
                  case ETHERTYPE_IPV6: {
                     retn = ArgusCreateIPv6Flow (model, (struct ip6_hdr *)model->ArgusThisIpHdr);
                     return (retn);
                  }
                  case ETHERTYPE_ARP:
                  case ETHERTYPE_REVARP: {
                     model->ArgusThisLength = length;
                     retn = ArgusCreateArpFlow (model, ep);
                     return (retn);
                  }

                  case ARGUS_802_11_HDR: {
                     model->ArgusThisLength = length;
                     /* LLC inspection may already have advanced the payload cursor. */
                     retn = ArgusCreate80211Flow(model, model->ArgusThisPacket);
                     return (retn);
                  }

                  case ARGUS_ISIS:
                     retn = ArgusCreateIsisFlow (model, (struct isis_common_header *) model->ArgusThisUpHdr);
                     return (retn);

                  case ETHERTYPE_UDTOE:
                     retn = ArgusCreateUDTFlow (model, (struct udt_header *) model->ArgusThisUpHdr);
                     return (retn);
              }

              if (model->ArgusThisIpHdr) {
                 model->ArgusThisNetworkFlowType &= 0xFFFF0000;
                 model->ArgusThisNetworkFlowType |= ETHERTYPE_IP;
                 retn = ArgusCreateIPv4Flow (model, (struct ip *)model->ArgusThisIpHdr);
                 break;
              }

/* drop through to here if above protocols didn't do it */
            case ARGUS_FLOW_KEY_LAYER_2_MATRIX:
               /* ep may point at a too-short captured buffer (e.g. when
                * ArgusProcessEtherHdr rejected it for insufficient length) --
                * ep != NULL alone doesn't guarantee sizeof(struct ether_header)
                * bytes are actually available before reading ether_shost/ether_dhost. */
               if (ep != NULL && STRUCTCAPTURED(model, *ep)) {
                  int dstgteq = 1, i;
                  model->ArgusThisLength = length;
                  model->ArgusThisFlow->hdr.type            = ARGUS_FLOW_DSR;
                  model->ArgusThisFlow->hdr.subtype         = ARGUS_FLOW_CLASSIC5TUPLE;
                  model->ArgusThisFlow->hdr.argus_dsrvl8.qual = ARGUS_TYPE_ETHER;
                  model->ArgusThisFlow->hdr.argus_dsrvl8.len  = 5;

#if !defined(ETH_ALEN)
#define ETH_ALEN   6
#endif
                  if (model->ArgusFlowType == ARGUS_BIDIRECTIONAL) {
                     for (i = 0; i < ETH_ALEN; i++) {
                        if (((unsigned char *)&ep->ether_shost)[i] != ((unsigned char *)&ep->ether_dhost)[i]) {
                           if (((unsigned char *)&ep->ether_shost)[i] > ((unsigned char *)&ep->ether_dhost)[i])
                              dstgteq = 0;
                           break;
                        }
                     }
                  }

                  if (dstgteq) {
                     bcopy ((char *) ep, (char *)&model->ArgusThisFlow->mac_flow.ehdr, sizeof (struct ether_header));
                  } else {
                     model->state |= ARGUS_DIRECTION;
                     bcopy ((char *)&ep->ether_shost, (char *)&model->ArgusThisFlow->mac_flow.ehdr.ether_dhost, ETH_ALEN);
                     bcopy ((char *)&ep->ether_dhost, (char *)&model->ArgusThisFlow->mac_flow.ehdr.ether_shost, ETH_ALEN);
                  }
                  model->ArgusThisFlow->mac_flow.ehdr.ether_type = ntohs(ep->ether_type);

                  if (model->ArgusThisEncaps & ARGUS_ENCAPS_LLC) {
                     model->ArgusThisFlow->mac_flow.ehdr.ether_type = 0;
                     switch (model->ArgusThisNetworkFlowType & 0xFFFF) {
                        case ARGUS_CLNS:
                        case ARGUS_ESIS:
                        case ARGUS_NULLNS:
                           break;

                        default:
                           model->ArgusThisNetworkFlowType &= ~(0xFFFF);
                           break;
                     }
                     if (dstgteq) {
                        model->ArgusThisFlow->mac_flow.ssap = model->ArgusThisLLC->ssap;
                        model->ArgusThisFlow->mac_flow.dsap = model->ArgusThisLLC->dsap;
                     } else {
                        model->ArgusThisFlow->mac_flow.ssap = model->ArgusThisLLC->dsap;
                        model->ArgusThisFlow->mac_flow.dsap = model->ArgusThisLLC->ssap;
                     }
                  } else {
                     model->ArgusThisFlow->mac_flow.ssap = 0;
                     model->ArgusThisFlow->mac_flow.dsap = 0;
                  }
               }
               break;

            case ARGUS_FLOW_KEY_LOCAL_MPLS:
            case ARGUS_FLOW_KEY_COMPLETE_MPLS:
               break;

            case ARGUS_FLOW_KEY_VLAN:
               break;
         }
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (9, "ArgusCreateFlow() returning %p\n", retn);
#endif 

   return (retn);
}


int ArgusGenerateStartRecords = 0;

struct ArgusFlowStruct *
ArgusNewFlow (struct ArgusModelerStruct *model, struct ArgusSystemFlow *flow, struct ArgusHashStruct *hstruct, struct ArgusQueueStruct *queue)
{
   struct ArgusFlowStruct *flowstr = NULL;
   int timeout = ARGUS_OTHERTIMEOUT, userlen = 0;
   int len = flow->hdr.argus_dsrvl8.len;

   if (len > 0) {
      int keystroke = getArgusKeystroke(model);
      flowstr = ArgusAllocFlow(keystroke);
      if (flowstr != NULL) {
         /* One writer per model; a management report can sample it at any time. */
         long long created = atomic_load_explicit(&model->ArgusTotalNewFlows, memory_order_relaxed);
         atomic_store_explicit(&model->ArgusTotalNewFlows, created + 1, memory_order_relaxed);
         userlen = getArgusUserDataLen(model);
         flowstr->status          = ARGUS_START;
         flowstr->state           = model->state & ARGUS_DIRECTION;
         flowstr->trans           = model->ArgusTransactionNum++;
         flowstr->userlen         = userlen;

         flowstr->srcint          = -1;
         flowstr->dstint          = -1;

         if (queue != NULL) {
            flowstr->qhdr.lasttime.tv_sec  = model->ArgusGlobalTime.tv_sec;
            flowstr->qhdr.lasttime.tv_usec = model->ArgusGlobalTime.tv_usec;
         }

         flowstr->dsrs[ARGUS_FLOW_INDEX] = (struct ArgusDSRHeader *) &flowstr->canon.flow.hdr;
         flowstr->canon.flow.hdr = flow->hdr;

         bcopy ((char *)&flow->flow_un, (char *)&flowstr->canon.flow.flow_un, (flow->hdr.argus_dsrvl8.len - 1) * 4);
         flowstr->dsrindex |= 1 << ARGUS_FLOW_INDEX;

         if (flowstr->state & ARGUS_DIRECTION)
            flowstr->dsrs[ARGUS_FLOW_INDEX]->subtype |= ARGUS_REVERSE;

         if (hstruct != NULL) {
            if (ArgusAddHashEntry(model->ArgusHashTable, flowstr, hstruct) != NULL) {
               if (queue != NULL)
                  ArgusPushQueue(queue, &flowstr->qhdr, ARGUS_LOCK);
            } else
               ArgusLog (LOG_ERR, "ArgusNewFlow() ArgusAddHashEntry error %s.\n", strerror(errno));
         }

         if (keystroke > 0) {
            if (keystroke & ARGUS_SSH_KEYSTROKE)
               flowstr->status |= ARGUS_SSH_MONITOR;
            flowstr->skey.prev_pno = 0 - model->ArgusKeyStroke.gpc_max;
         }

      } else
         return NULL;

      switch (model->ArgusThisNetworkFlowType & 0xFFFF) {
         case ETHERTYPE_IPV6: 
         case ETHERTYPE_IP:
            timeout = model->ArgusIPTimeout;
            model->ArgusTotalIPFlows++;
            if (ArgusControlPlaneProtocol(model, flowstr))
               flowstr->userlen = ARGUS_MAXSNAPLEN;
            break;
 
         case ETHERTYPE_ARP:
         case ETHERTYPE_REVARP:
            timeout = model->ArgusARPTimeout;
            model->ArgusTotalNonIPFlows++;
            if (getArgusControlMonitor(model))
               flowstr->userlen = ARGUS_MAXSNAPLEN;
            break;
 
          case ARGUS_ISIS:
             timeout = model->ArgusOtherTimeout;
             model->ArgusTotalNonIPFlows++;
             if (getArgusControlMonitor(model))
                flowstr->userlen = ARGUS_MAXSNAPLEN;
             break;

          case ETHERTYPE_PRP:
             timeout = model->ArgusOtherTimeout;
             model->ArgusTotalNonIPFlows++;
             if (getArgusControlMonitor(model))
                flowstr->userlen = ARGUS_MAXSNAPLEN;
             break;

          default:
            model->ArgusTotalNonIPFlows++;
            timeout = model->ArgusOtherTimeout;
            break;
      }

      flowstr->timeout         = timeout;

   } else
      ArgusLog (LOG_WARNING, "ArgusNewFlow() flow key is not correct len equals zero\n");

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusNewFlow() returning %p\n", flowstr);
#endif 

   return (flowstr);
}


extern void ArgusZeroRecord(struct ArgusFlowStruct *);
void ArgusUpdateBasicFlow (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char);


void
ArgusUpdateBasicFlow (struct ArgusModelerStruct *model, struct ArgusFlowStruct *flow, unsigned char state)
{
   struct ArgusTransportStruct *trans;
   struct ArgusTimeStruct *dtime, *otime = NULL;
   struct ArgusEncapsStruct *encaps;
   struct ArgusMetricStruct *metric;
   struct ArgusNetworkStruct *net;
   struct ArgusMplsStruct *mpls;
   struct ArgusVlanStruct *vlan;
   struct ArgusVxLanStruct *vxlan;
   struct ArgusGreStruct *gre;
   struct ArgusGeneveStruct *gen;
   struct ArgusTimeObject *time;
   struct ArgusContextStruct *context;
   struct ArgusJitterStruct *jitter;
   model->ArgusTotalUpdates++;

   if (flow->status & ARGUS_RECORD_WRITTEN)
      ArgusZeroRecord(flow);

   model->ArgusThisDir = ((flow->state & ARGUS_DIRECTION) == (model->state & ARGUS_DIRECTION));

   if ((trans = (struct ArgusTransportStruct *) flow->dsrs[ARGUS_TRANSPORT_INDEX]) == NULL) {
      struct ArgusDeviceStruct *device = model->ArgusSrc->ArgusInterface[model->ArgusSrc->ArgusThisIndex].ArgusDevice;

      flow->dsrs[ARGUS_TRANSPORT_INDEX] = &flow->canon.trans.hdr;
      trans                             = (struct ArgusTransportStruct *) flow->dsrs[ARGUS_TRANSPORT_INDEX];
      trans->hdr                        = device->trans.hdr;
      trans->srcid                      = device->trans.srcid;
      flow->dsrindex |= 0x01 << ARGUS_TRANSPORT_INDEX;
   }

   if (model->ArgusThisDir) {
      if (flow->srcint >= 0) {
         if (flow->srcint != model->ArgusThisInterface) {
            flow->canon.encaps.hdr.argus_dsrvl8.qual |= ARGUS_SRC_INT_CHANGED;
         }
      } else
         flow->srcint = model->ArgusThisInterface;
   } else {
      if (flow->dstint >= 0) {
         if (flow->dstint != model->ArgusThisInterface) {
            flow->canon.encaps.hdr.argus_dsrvl8.qual |= ARGUS_DST_INT_CHANGED;
         }
      } else 
         flow->dstint = model->ArgusThisInterface;
   }

   if ((encaps = (struct ArgusEncapsStruct *) flow->dsrs[ARGUS_ENCAPS_INDEX]) == NULL) {
      flow->dsrs[ARGUS_ENCAPS_INDEX] = (struct ArgusDSRHeader *) &flow->canon.encaps.hdr;
      encaps = (struct ArgusEncapsStruct *) flow->dsrs[ARGUS_ENCAPS_INDEX];
      memset(encaps, 0, sizeof(*encaps));
      encaps->hdr.type              = ARGUS_ENCAPS_DSR;
      encaps->hdr.argus_dsrvl8.len  = 3;
      flow->dsrindex |= 0x01 << ARGUS_ENCAPS_INDEX;

      /*
       * ArgusGenerateRecord() (below, ARGUS_ENCAPS_INDEX case) reads
       * encaps->sbuf/dbuf back out in whole 4-byte units, using
       * ((encaps->slen + 3) / 4) / ((encaps->dlen + 3) / 4) -- i.e. rounded
       * UP to the next 4-byte boundary, the same convention every other
       * variable-length DSR payload in this file uses (see, e.g.,
       * ArgusFragObject/ArgusMetricStruct's "(sizeof(...) + 3) / 4" length
       * fields elsewhere in this function). But encaps->slen/dlen is a raw
       * captured-byte count (model->ArgusThisEncapsLength: an arbitrary
       * ptr-difference through variable-length encapsulation headers, with
       * no 4-byte-alignment guarantee), and the buffer below was allocated
       * with exactly that many bytes -- not rounded up to match. Whenever
       * slen/dlen is not itself already a multiple of 4, the rountripped
       * read in ArgusGenerateRecord() reads past the end of this
       * allocation. Fixed by rounding the allocation size up to the same
       * 4-byte boundary the read side already assumes; ArgusCalloc()
       * zero-fills the extra padding bytes, so the rounded-up read also
       * can't leak adjacent heap contents into the generated record.
       */
      if (model->ArgusThisDir) {
         encaps->src = model->ArgusThisEncaps;
         if (model->ArgusEncapsCapture) {
            if ((encaps->slen = model->ArgusThisEncapsLength) > 0) {
               if ((encaps->sbuf = (void *) ArgusCalloc(1, ((encaps->slen + 3) / 4) * 4)) != NULL) {
                  memcpy(encaps->sbuf, model->ArgusThisPacket, encaps->slen);
               }
            }
         }
      } else {
         encaps->dst = model->ArgusThisEncaps;
         if (model->ArgusEncapsCapture) {
            if ((encaps->dlen = model->ArgusThisEncapsLength) > 0) {
               if ((encaps->dbuf = (void *) ArgusCalloc(1, ((encaps->dlen + 3) / 4) * 4)) != NULL) {
                  memcpy(encaps->dbuf, model->ArgusThisPacket, encaps->dlen);
               }
            }
         }
      }

   } else {
      if (model->ArgusThisDir) {
         if (flow->canon.encaps.src != model->ArgusThisEncaps) {
            if (flow->canon.encaps.src) 
               flow->canon.encaps.hdr.argus_dsrvl8.qual |= ARGUS_SRC_CHANGED;
            flow->canon.encaps.src |= model->ArgusThisEncaps;
         }
         if (model->ArgusEncapsCapture) {
            if (encaps->slen == 0) {
               if ((encaps->slen = model->ArgusThisEncapsLength) > 0) {
                  if ((encaps->sbuf = (void *) ArgusCalloc(1, ((encaps->slen + 3) / 4) * 4)) != NULL) {
                     memcpy(encaps->sbuf, model->ArgusThisPacket, encaps->slen);
                  }
               }
            }
         }
   
      } else {
         if (flow->canon.encaps.dst != model->ArgusThisEncaps) {
            if (flow->canon.encaps.dst) 
               flow->canon.encaps.hdr.argus_dsrvl8.qual |= ARGUS_DST_CHANGED;
            flow->canon.encaps.dst |= model->ArgusThisEncaps;
         }
         if (model->ArgusEncapsCapture) {
            if (encaps->dlen == 0) {
               if ((encaps->dlen = model->ArgusThisEncapsLength) > 0) {
                  if ((encaps->dbuf = (void *) ArgusCalloc(1, ((encaps->dlen + 3) / 4) * 4)) != NULL) {
                     memcpy(encaps->dbuf, model->ArgusThisPacket, encaps->dlen);
                  }
               }  
            }  
         }  
      }
   }

   if ((metric = (struct ArgusMetricStruct *) flow->dsrs[ARGUS_METRIC_INDEX]) == NULL) {
      metric = (struct ArgusMetricStruct *)&flow->canon.metric.hdr;
      memset(metric, 0, sizeof(*metric));
      flow->dsrs[ARGUS_METRIC_INDEX] = (struct ArgusDSRHeader *) metric;
      metric->hdr.type               = ARGUS_METER_DSR;
      metric->hdr.argus_dsrvl8.len   = (sizeof(struct ArgusMetricStruct) + 3) / 4;

      flow->dsrindex |= 1 << ARGUS_METRIC_INDEX;
   }

   if ((time = (struct ArgusTimeObject *) flow->dsrs[ARGUS_TIME_INDEX]) == NULL) {
      time = &flow->canon.time;
      memset(time, 0, sizeof(*time));
      flow->dsrs[ARGUS_TIME_INDEX] = (struct ArgusDSRHeader *) time;
      time->hdr.type               = ARGUS_TIME_DSR;
      time->hdr.subtype            = ARGUS_TIME_ABSOLUTE_TIMESTAMP;

      /* The global time precision must be independent of pcap device
       * precision.  ArgusGlobalTime is always scaled to nanoseconds,
       * if argus is compiled with nanosecond support, and always scaled
       * to microseconds otherwise.
       */
#if defined(ARGUS_NANOSECONDS)
      time->hdr.argus_dsrvl8.qual  = ARGUS_TYPE_UTC_NANOSECONDS;
#else
      time->hdr.argus_dsrvl8.qual  = ARGUS_TYPE_UTC_MICROSECONDS;
#endif
      time->hdr.argus_dsrvl8.len   = 3;

      if (model->ArgusThisDir) {
         dtime = &time->src;
         otime = &time->dst;
      } else {
         dtime = &time->dst;
         otime = &time->src;
      }
      dtime->start.tv_sec  = model->ArgusGlobalTime.tv_sec;
      dtime->start.tv_usec = model->ArgusGlobalTime.tv_usec;

   } else {
      if (model->ArgusThisDir) {
         dtime = &time->src;
         otime = &time->dst;
      } else {
         dtime = &time->dst;
         otime = &time->src;
      }
      if (dtime->start.tv_sec == 0) {
         dtime->start.tv_sec  = model->ArgusGlobalTime.tv_sec;
         dtime->start.tv_usec = model->ArgusGlobalTime.tv_usec;
         if (otime->start.tv_sec) {
            time->hdr.subtype           = ARGUS_TIME_ABSOLUTE_RANGE;
         }

      } else {
         dtime->end.tv_sec  = model->ArgusGlobalTime.tv_sec;
         dtime->end.tv_usec = model->ArgusGlobalTime.tv_usec;
         time->hdr.subtype  = ARGUS_TIME_ABSOLUTE_RANGE;
      }
   }
   flow->dsrindex |= 1 << ARGUS_TIME_INDEX;

   if (getArgusCreationTime (model)) {
      if ((context = (struct ArgusContextStruct *) flow->dsrs[ARGUS_CONTEXT_INDEX]) == NULL) {
         if ((time = (struct ArgusTimeObject *) flow->dsrs[ARGUS_TIME_INDEX]) != NULL) {
            context = &flow->canon.context;
            memset(context, 0, sizeof(*context));
            flow->dsrs[ARGUS_CONTEXT_INDEX] = (struct ArgusDSRHeader *) context;
            context->hdr.type               = ARGUS_CONTEXT_DSR;
            context->hdr.subtype            = ARGUS_TIME_ABSOLUTE_TIMESTAMP;
            context->hdr.argus_dsrvl8.len   = 3;
            context->ctime.tv_sec           = model->ArgusGlobalTime.tv_sec;
            context->ctime.tv_usec          = model->ArgusGlobalTime.tv_usec;

            flow->dsrindex |= 1 << ARGUS_CONTEXT_INDEX;
         }
      }
   }

   if (getArgusHashflag (model)) {
      struct ArgusFlowHashStruct *hash;
      if ((hash = (struct ArgusFlowHashStruct *) flow->dsrs[ARGUS_FLOW_HASH_INDEX]) == NULL) {
         hash = (struct ArgusFlowHashStruct *) &flow->canon.hash.hdr;
         memset(hash, 0, sizeof(*hash));
         flow->dsrs[ARGUS_FLOW_HASH_INDEX] = &hash->hdr;
         hash->hdr.type                = ARGUS_FLOW_HASH_DSR;
//       hash->hdr.subtype             = 0;
//       hash->hdr.argus_dsrvl8.qual   = 0;
         hash->hdr.argus_dsrvl8.len    = 3;

         if (model->hstruct != NULL) {
            /* Keep the v5 hash DSR stable across sensor runs. Compute it
             * only when creating this DSR, not on every table lookup. */
            const struct ArgusHashStruct *key = model->hstruct;
            unsigned int value = 0;
            for (unsigned int i = 0; i < key->len; i++)
               value ^= key->key[i];
            value ^= value >> 16;
            value ^= value >> 8;
            hash->hash = value;
            if (model->ArgusHashTableSize > 1)
               hash->ind = value % (model->ArgusHashTableSize - 1);
         }

         flow->dsrindex |= 1 << ARGUS_FLOW_HASH_INDEX;
      }
   }

   if (getArgusmflag (model)) {
      struct ArgusMacStruct *mac;
      if ((mac = (struct ArgusMacStruct *) flow->dsrs[ARGUS_MAC_INDEX]) == NULL) {
         if (model->ArgusThisEpHdr != NULL) {
            mac = (struct ArgusMacStruct *) &flow->canon.mac.hdr;
            memset(mac, 0, sizeof(*mac));
            flow->dsrs[ARGUS_MAC_INDEX] = &mac->hdr;
            mac->hdr.type                = ARGUS_MAC_DSR;
            mac->hdr.subtype             = ARGUS_MAC_DSR_BASE;
            mac->hdr.argus_dsrvl8.qual   = 0;
            mac->hdr.argus_dsrvl8.len    = ARGUS_MAC_DSR_BASE_LEN;

            if (model->ArgusThisDir) {
               bcopy ((char *)model->ArgusThisEpHdr, (char *)&mac->mac.mac_union.ether, sizeof(struct ether_header));
            } else {
               bcopy ((char *)&model->ArgusThisEpHdr->ether_dhost, 
                      (char *)&mac->mac.mac_union.ether.ehdr.ether_shost, sizeof(struct ether_addr));
               bcopy ((char *)&model->ArgusThisEpHdr->ether_shost, 
                      (char *)&mac->mac.mac_union.ether.ehdr.ether_dhost, sizeof(struct ether_addr));
            }
            mac->mac.mac_union.ether.ehdr.ether_type = ntohs(model->ArgusThisEpHdr->ether_type); 

            flow->dsrindex |= 1 << ARGUS_MAC_INDEX;
         }

      } else if (model->ArgusThisEpHdr != NULL) {
         if (model->ArgusThisDir) {
            if (bcmp ((char *)&model->ArgusThisEpHdr->ether_shost,
                      (char *)&mac->mac.mac_union.ether.ehdr.ether_shost, sizeof(struct ether_addr)) ||
                bcmp ((char *)&model->ArgusThisEpHdr->ether_dhost,
                      (char *)&mac->mac.mac_union.ether.ehdr.ether_dhost, sizeof(struct ether_addr)) ||
               mac->mac.mac_union.ether.ehdr.ether_type != ntohs(model->ArgusThisEpHdr->ether_type))
               mac->hdr.argus_dsrvl8.qual |= ARGUS_SRC_MULTIPATH;

         } else {
            if (bcmp ((char *)&model->ArgusThisEpHdr->ether_dhost, 
                      (char *)&mac->mac.mac_union.ether.ehdr.ether_shost, sizeof(struct ether_addr)) ||
                bcmp ((char *)&model->ArgusThisEpHdr->ether_shost, 
                      (char *)&mac->mac.mac_union.ether.ehdr.ether_dhost, sizeof(struct ether_addr)) ||
               mac->mac.mac_union.ether.ehdr.ether_type != ntohs(model->ArgusThisEpHdr->ether_type)) 
               mac->hdr.argus_dsrvl8.qual |= ARGUS_DST_MULTIPATH;
         }
      }
   }

   if ((net = (struct ArgusNetworkStruct *) flow->dsrs[ARGUS_NETWORK_INDEX]) == NULL) {
      net = (struct ArgusNetworkStruct *) &flow->canon.net;
      memset(net, 0, sizeof(*net));
      flow->dsrs[ARGUS_NETWORK_INDEX] = (struct ArgusDSRHeader *) net;

      if ((state == ARGUS_START) && (model->ArgusThisFlow->hdr.argus_dsrvl8.qual & ARGUS_FRAGMENT)) {
         net->hdr.type              = ARGUS_NETWORK_DSR;
         net->hdr.subtype           = ARGUS_NETWORK_SUBTYPE_FRAG;
         net->hdr.argus_dsrvl8.qual = 0;
         net->hdr.argus_dsrvl8.len  = 1 + sizeof(struct ArgusFragSummary)/4;
      } else {
         net->hdr.type              = ARGUS_NETWORK_DSR;
         net->hdr.argus_dsrvl8.len  = 1;
      }
      flow->dsrindex |= 1U << ARGUS_NETWORK_INDEX;
   }
   if (model->ArgusThisEncaps & ARGUS_ENCAPS_MPLS) {
      int value;
      if ((mpls = (struct ArgusMplsStruct *) flow->dsrs[ARGUS_MPLS_INDEX]) == NULL) {
         mpls = (struct ArgusMplsStruct *) &flow->canon.mpls;
         memset(mpls, 0, sizeof(*mpls));
         flow->dsrs[ARGUS_MPLS_INDEX] = (struct ArgusDSRHeader *) mpls;
         mpls->hdr.type                = ARGUS_MPLS_DSR;
         mpls->hdr.subtype             = 0;
         mpls->hdr.argus_dsrvl8.qual   = 0;
         mpls->hdr.argus_dsrvl8.len    = 1;
         flow->dsrindex |= 1 << ARGUS_MPLS_INDEX;
      }

      if (model->ArgusThisDir) {
         value = mpls->hdr.argus_dsrvl8.qual & 0x0F;
         mpls->hdr.argus_dsrvl8.qual = ((model->ArgusThisMplsLabelIndex & 0x0F) << 4) | value;
         mpls->slabel = model->ArgusThisMplsLabel;

      } else {
         value = mpls->hdr.argus_dsrvl8.qual & 0xF0;
         mpls->hdr.argus_dsrvl8.qual = (model->ArgusThisMplsLabelIndex & 0x0F) | value;
         mpls->dlabel = model->ArgusThisMplsLabel;
      }
   }

   if (model->ArgusThisEncaps & ARGUS_ENCAPS_8021Q) {
      if ((vlan = (struct ArgusVlanStruct *) flow->dsrs[ARGUS_VLAN_INDEX]) == NULL) {
         vlan = (struct ArgusVlanStruct *) &flow->canon.vlan;
         memset(vlan, 0, sizeof(*vlan));
         flow->dsrs[ARGUS_VLAN_INDEX] = (struct ArgusDSRHeader *) vlan;
         vlan->hdr.type               = ARGUS_VLAN_DSR;
         vlan->hdr.subtype            = 0;
         vlan->hdr.argus_dsrvl8.qual  = 0;
         vlan->hdr.argus_dsrvl8.len   = 2;
         flow->dsrindex |= 1 << ARGUS_VLAN_INDEX;
      }

      if (model->ArgusThisDir) {
         vlan->sid = model->ArgusThisPacket8021QEncaps;
         vlan->hdr.argus_dsrvl8.qual |= ARGUS_SRC_VLAN;

      } else {
         vlan->did = model->ArgusThisPacket8021QEncaps;
         vlan->hdr.argus_dsrvl8.qual |= ARGUS_DST_VLAN;
      }
   }

   if (model->ArgusThisEncaps & ARGUS_ENCAPS_VXLAN) {
      if ((vxlan = (struct ArgusVxLanStruct *) flow->dsrs[ARGUS_VXLAN_INDEX]) == NULL) {
         vxlan = (struct ArgusVxLanStruct *) &flow->canon.vxlan;
         memset(vxlan, 0, sizeof(*vxlan));
         flow->dsrs[ARGUS_VXLAN_INDEX] = (struct ArgusDSRHeader *) vxlan;
         vxlan->hdr.type               = ARGUS_VXLAN_DSR;
         vxlan->hdr.subtype            = 0;
         vxlan->hdr.argus_dsrvl8.qual  = 0;
         vxlan->hdr.argus_dsrvl8.len   = 3;
         flow->dsrindex |= 1 << ARGUS_VXLAN_INDEX;
      }

      if (model->ArgusThisDir) {
         vxlan->svnid = model->ArgusThisVxLanVni;
         vxlan->hdr.argus_dsrvl8.qual |= ARGUS_SRC_VXLAN;

      } else {
         vxlan->dvnid = model->ArgusThisVxLanVni;
         vxlan->hdr.argus_dsrvl8.qual |= ARGUS_DST_VXLAN;
      }
   }

   if (model->ArgusThisEncaps & ARGUS_ENCAPS_GENEVE) {
      if ((gen = (struct ArgusGeneveStruct *) flow->dsrs[ARGUS_GENEVE_INDEX]) == NULL) {
         gen = (struct ArgusGeneveStruct *) &flow->canon.gen;
         memset(gen, 0, sizeof(*gen));
         flow->dsrs[ARGUS_GENEVE_INDEX] = (struct ArgusDSRHeader *) gen;
         gen->hdr.type               = ARGUS_GENEVE_DSR;
         gen->hdr.subtype            = 0;
         gen->hdr.argus_dsrvl8.qual  = 0;
         flow->dsrindex |= 1 << ARGUS_GENEVE_INDEX;

         gen->flags = model->ArgusThisGeneve->flags;
         gen->ptype = model->ArgusThisGeneve->ptype;
         bcopy(model->ArgusThisGeneve->tflow, &gen->tflow, sizeof(gen->tflow));

         gen->hdr.argus_dsrvl8.len = gen->tflow.hdr.argus_dsrvl8.len + 3;
      }
   }

   if (model->ArgusThisEncaps & ARGUS_ENCAPS_GRE) {
      if ((gre = (struct ArgusGreStruct *) flow->dsrs[ARGUS_GRE_INDEX]) == NULL) {
         gre = (struct ArgusGreStruct *) &flow->canon.gre;
         memset(gre, 0, sizeof(*gre));
         flow->dsrs[ARGUS_GRE_INDEX] = (struct ArgusDSRHeader *) gre;
         gre->hdr.type               = ARGUS_GRE_DSR;
         gre->hdr.subtype            = 0;
         gre->hdr.argus_dsrvl8.qual  = 0;
         flow->dsrindex |= 1 << ARGUS_GRE_INDEX;

         gre->flags = model->ArgusThisGre->flags;
         gre->proto = model->ArgusThisGre->proto;
         bcopy(model->ArgusThisGre->tflow, &gre->tflow, sizeof(gre->tflow));

         gre->hdr.argus_dsrvl8.len   = gre->tflow.hdr.argus_dsrvl8.len + 2;
      }

      if (model->ArgusThisDir) {
      } else {
      }
   }

   if (model->ArgusGenerateTime) {
      if ((jitter = (struct ArgusJitterStruct *) flow->dsrs[ARGUS_JITTER_INDEX]) == NULL) {
         jitter = (struct ArgusJitterStruct *) &flow->canon.jitter;
         memset(jitter, 0, sizeof(*jitter));
         flow->dsrs[ARGUS_JITTER_INDEX]    = (struct ArgusDSRHeader *) jitter;
         jitter->hdr.type                  = ARGUS_JITTER_DSR;
         jitter->hdr.subtype               = 0;
         jitter->hdr.argus_dsrvl8.len      = 1;

         flow->dsrindex |= 1 << ARGUS_JITTER_INDEX;

         flow->stime.act.minval  = FLT_MAX;
         flow->stime.idle.minval = FLT_MAX;
         flow->dtime.act.minval  = FLT_MAX;
         flow->dtime.idle.minval = FLT_MAX;
      }
   }
}


int
ArgusFlowPacketDuplicate (struct ArgusModelerStruct *model, struct ArgusFlowStruct *flow)
{
   int retn = 0;

   if (model->ArgusThisIpHdr) {
/*
      struct ArgusIPAttrStruct *attr;

      if ((attr = (struct ArgusIPAttrStruct *) flow->dsrs[ARGUS_IPATTR_INDEX]) != NULL) {
         switch (model->ArgusThisNetworkFlowType & 0xFFFF) {
            case ETHERTYPE_IP: {
               struct ip *iphdr = (struct ip *) model->ArgusThisIpHdr;

               if (model->ArgusThisDir) {
                  if ((attr->src.ip_id == iphdr->ip_id) &&
                      (attr->src.tos == iphdr->ip_tos)  &&
                      (attr->src.options == model->ArgusOptionIndicator)) 
                     match = 1;
               } else {
                  if ((attr->dst.ip_id == iphdr->ip_id) &&
                      (attr->dst.tos == iphdr->ip_tos)  &&
                      (attr->dst.options == model->ArgusOptionIndicator)) 
                     match = 1;
               }
               break;
            }

            case ETHERTYPE_IPV6: {
               struct ip6_hdr *iphdr  = (struct ip6_hdr *) model->ArgusThisIpHdr;
               unsigned int flowid    = iphdr->ip6_flow;
               unsigned short ftos    = (flowid >> 16);
               unsigned char tos      = ((ntohs(ftos) >> 4) & 0x00FF);
               unsigned char ttl      = iphdr->ip6_hlim;

               if (model->ArgusThisDir) {
                  if ((attr->src.ttl == ttl) &&
                      (attr->src.tos == tos)  &&
                      (attr->src.options == model->ArgusOptionIndicator)) 
                     match = 1;
               } else {
                  if ((attr->dst.ttl == ttl) &&
                      (attr->dst.tos == tos)  &&
                      (attr->dst.options == model->ArgusOptionIndicator)) 
                     match = 1;
               }
               break;
            }
         }
      }
*/
   }

#ifdef ARGUSDEBUG
   ArgusDebug (5, "ArgusFlowPacketDuplicate (%p, %p) returning %d\n", model, flow, retn);
#endif 
   return (retn);
}


struct ArgusFlowStruct *
ArgusUpdateFlow (struct ArgusModelerStruct *model, struct ArgusFlowStruct *flow, unsigned char state, unsigned char update)
{
   struct ArgusFlowStruct *retn = flow;

   ArgusUpdateBasicFlow (model, flow, state);

   if (model->ArgusThisIpHdr) {
      struct ArgusIPAttrStruct *attr = NULL;

      if ((attr = (struct ArgusIPAttrStruct *) flow->dsrs[ARGUS_IPATTR_INDEX]) == NULL) {
         flow->dsrs[ARGUS_IPATTR_INDEX] = &flow->canon.attr.hdr;
         attr = &flow->canon.attr;
         memset(attr, 0, sizeof(*attr));
         attr->hdr.type              = ARGUS_IPATTR_DSR;
         attr->hdr.subtype           = 0;
         attr->hdr.argus_dsrvl8.qual = 0;
         attr->hdr.argus_dsrvl8.len  = 1;
         flow->dsrindex |= 1 << ARGUS_IPATTR_INDEX;
      }

#if !defined(IPTOS_CE)
#define IPTOS_CE                0x01    /* congestion experienced */
#define IPTOS_ECT               0x02    /* ECN-capable transport */
#endif

      switch (model->ArgusThisNetworkFlowType & 0xFFFF) {
         case ETHERTYPE_IP: {
            struct ip *iphdr = (struct ip *) model->ArgusThisIpHdr;
            u_short ip_off = ntohs(iphdr->ip_off);
            int first = (ip_off & (IP_MF | 0x1fff)) == IP_MF &&
                        !(model->ArgusThisFlow->hdr.argus_dsrvl8.qual & ARGUS_FRAGMENT);
            int fragment_length = model->ArgusThisFragmentLength;

            if (model->ArgusThisDir) {
               if (!(attr->hdr.argus_dsrvl8.qual & ARGUS_IPATTR_SRC)) {
                  attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_SRC;
               }

               attr->src.ttl = iphdr->ip_ttl;
               attr->src.tos = iphdr->ip_tos;
               attr->src.ip_id = iphdr->ip_id;

               if ((attr->src.options = model->ArgusOptionIndicator) != 0)
                  attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_SRC_OPTIONS;
               if ((attr->src.tos & (IPTOS_CE | IPTOS_ECT)) == (IPTOS_CE | IPTOS_ECT))
                  attr->src.status |= ARGUS_ECN_CONGESTED;
            } else {
               if (!(attr->hdr.argus_dsrvl8.qual & ARGUS_IPATTR_DST)) {
                  attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_DST;
               }

               attr->dst.ttl = iphdr->ip_ttl;
               attr->dst.tos = iphdr->ip_tos;
               attr->dst.ip_id = iphdr->ip_id;

               if ((attr->dst.options = model->ArgusOptionIndicator) != 0)
                  attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_DST_OPTIONS;
     
               if ((attr->dst.tos & (IPTOS_CE | IPTOS_ECT)) == (IPTOS_CE | IPTOS_ECT))
                  attr->dst.status |= ARGUS_ECN_CONGESTED;
            }

            retn = ArgusUpdateState (model, flow, state, update);

            if (!retn)
               return NULL;

            if ((model->ArgusFlowKey & ARGUS_FLOW_KEY_CLASSIC5TUPLE) && first) {
/*
         This is also a fragment, so we need to setup the expected fragment
         cache, so we can find the fragments that will be coming in.
         So get the fragment flow descriptor, and either find the flow
         or install one.  If the fragment descriptor exists, then we're
         now able to update the parent flow, if it hasn't been done.

         Add this fragment to the parents fragment list, so we can find
         them if we have to deallocate the parent.
*/
               struct ArgusSystemFlow *fflow = NULL;
               struct ArgusFlowStruct *frag = NULL;
               int tstate = model->state;
               int user_index = model->ArgusThisDir ? ARGUS_SRCUSERDATA_INDEX : ARGUS_DSTUSERDATA_INDEX;

               if (model->ArgusThisDir)
                  attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_SRC_FRAGMENTS;
               else
                  attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_DST_FRAGMENTS;

               if ((fflow = ArgusCreateFRAGFlow (model, iphdr, ETHERTYPE_IP)) == NULL)
                  ArgusLog (LOG_ERR, "ArgusCreateFRAGFlow() returned NULL.\n");

               ArgusCreateFlowKey(model, fflow, model->hstruct);
                  
               if ((frag = ArgusFindFlow (model, model->hstruct)) == NULL) {
                  if ((frag = ArgusNewFlow (model, fflow, model->hstruct, &flow->frag)) == NULL) {
                     model->state = tstate;
                     if (flow->userlen && update)
                        ArgusCaptureFirstIPv4Fragment(model, flow, NULL, iphdr, user_index);
                     break;
                  }
                
                  memset (&frag->canon.net, 0, sizeof(struct ArgusFragObject) + 4);
                  frag->canon.net.hdr.type            = ARGUS_NETWORK_DSR;
                  frag->canon.net.hdr.subtype         = ARGUS_NETWORK_SUBTYPE_FRAG;
                  frag->canon.net.hdr.argus_dsrvl8.qual = 0;
                  frag->canon.net.hdr.argus_dsrvl8.len  = 1 + sizeof(struct ArgusFragSummary)/4;
                  frag->dsrs[ARGUS_FRAG_INDEX] = (struct ArgusDSRHeader *) &frag->canon.net.hdr;
                  frag->dsrindex |= 1U << ARGUS_FRAG_INDEX;

                  frag->canon.net.net_union.frag.parent = flow;

                  ArgusUpdateBasicFlow (model, frag, state);

               } else {
                  if (frag->canon.net.hdr.subtype == ARGUS_NETWORK_SUBTYPE_FRAG) {
                     struct ArgusNetworkStruct *net = (struct ArgusNetworkStruct *)frag->dsrs[ARGUS_FRAG_INDEX];
                     struct ArgusFragObject *ofrag = &net->net_union.frag;

                     if (frag->status & ARGUS_RECORD_WRITTEN)
                        ArgusZeroRecord(frag);
                     net->hdr.argus_dsrvl8.qual |= ARGUS_FRAG_OUT_OF_ORDER;
                     if (ofrag->parent == NULL) {
                        ofrag->parent = flow;
                        if (frag->qhdr.queue != &flow->frag) {
                           ArgusRemoveFromQueue(frag->qhdr.queue, &frag->qhdr, ARGUS_LOCK);
                           ArgusAddToQueue(&flow->frag, &frag->qhdr, ARGUS_LOCK);
                        }
                     }
                  }
               }

               if (flow->userlen && update) {
                  int attached = frag->canon.net.hdr.subtype == ARGUS_NETWORK_SUBTYPE_FRAG &&
                                 frag->canon.net.net_union.frag.parent == flow;
                  ArgusCaptureFirstIPv4Fragment(model, flow, attached ? frag : NULL, iphdr, user_index);
               }
               /* ICMP may have inspected an embedded IP header. Coverage and
                * completion belong to the enclosing fragment, not that quote. */
               model->ArgusThisIpHdr = iphdr;
               model->ArgusThisFragmentLength = fragment_length;
               if (ArgusUpdateFRAGState (model, frag, state, ETHERTYPE_IP))
                  ArgusDeleteObject (frag);

               model->state = tstate;
   
            }
            break;
         }

         case ETHERTYPE_IPV6: {
            struct ip6_hdr *iphdr  = (struct ip6_hdr *) model->ArgusThisIpHdr;
            unsigned int flowid;
            unsigned short ftos;
            unsigned char tos;
            unsigned char ttl;
            struct ip6_frag *tfrag = model->ArgusThisIpv6Frag;
            int fragment_length = model->ArgusThisFragmentLength;

            if (!STRUCTCAPTURED(model, *iphdr))
               break;

            flowid = iphdr->ip6_flow;
            ftos   = (flowid >> 16);
            tos    = ((ntohs(ftos) >> 4) & 0x00FF);
            ttl    = iphdr->ip6_hlim;

            if (model->ArgusThisDir) {
               if (!(attr->hdr.argus_dsrvl8.qual & ARGUS_IPATTR_SRC)) {
                  attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_SRC;
               }
               attr->src.ttl = ttl;
               attr->src.tos = tos;
               attr->src.ip_id = 0;
               if ((attr->src.options = model->ArgusOptionIndicator) != 0)
                  attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_SRC_OPTIONS;
               if ((attr->src.tos & (IPTOS_CE | IPTOS_ECT)) == (IPTOS_CE | IPTOS_ECT))
                  attr->src.status |= ARGUS_ECN_CONGESTED;
            } else {
               if (!(attr->hdr.argus_dsrvl8.qual & ARGUS_IPATTR_DST)) {
                  attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_DST;
               }
               attr->dst.ttl = ttl;
               attr->dst.tos = tos;
               attr->dst.ip_id = 0;
               if ((attr->dst.options = model->ArgusOptionIndicator) != 0)
                  attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_DST_OPTIONS;

               if ((attr->dst.tos & (IPTOS_CE | IPTOS_ECT)) == (IPTOS_CE | IPTOS_ECT))
                  attr->dst.status |= ARGUS_ECN_CONGESTED;
            }

            retn = ArgusUpdateState (model, flow, state, update);

            if (model->ArgusFlowKey & ARGUS_FLOW_KEY_CLASSIC5TUPLE) {
               if (tfrag != NULL && retn != NULL) {
                  if ((tfrag->ip6f_offlg & IP6F_OFF_MASK) == 0) {
                     if ( tfrag->ip6f_offlg & IP6F_MORE_FRAG) {
/*
         This is also a fragment, so we need to setup the expected fragment
         cache, so we can find the fragments that will be coming in.
         So get the fragment flow descriptor, and either find the flow
         or install one.  If the fragment descriptor exists, then we're
         now able to update the parent flow, if it hasn't been done.

         Add this fragment to the parents fragment list, so we can find
         them if we have to deallocate the parent.
*/

                        struct ArgusSystemFlow *fflow = NULL;
                        struct ArgusFlowStruct *frag = NULL;
                        int tstate = model->state;

                        model->ArgusThisIpHdr = iphdr;
                        model->ArgusThisIpv6Frag = tfrag;
                        model->ArgusThisFragmentLength = fragment_length;
                        if ((fflow = ArgusCreateFRAGFlow (model, iphdr, ETHERTYPE_IPV6)) != NULL) {
                           if (model->ArgusThisDir)
                              attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_SRC_FRAGMENTS;
                           else
                              attr->hdr.argus_dsrvl8.qual |= ARGUS_IPATTR_DST_FRAGMENTS;
                           ArgusCreateFlowKey(model, fflow, model->hstruct);
                              
                           if ((frag = ArgusFindFlow (model, model->hstruct)) == NULL) {

/* 
   Ok so here things are correct, we're going to schedule the expected frag struct
   onto the parent flow, and proceed
*/

                              if ((frag = ArgusNewFlow (model, fflow, model->hstruct, &flow->frag)) == NULL) {
                                 model->state = tstate;
                                 break;
                              }
                            
                              memset (&frag->canon.net, 0, sizeof(struct ArgusFragObject) + 4);
                              frag->canon.net.hdr.type             = ARGUS_NETWORK_DSR;
                              frag->canon.net.hdr.subtype          = ARGUS_NETWORK_SUBTYPE_FRAG;
                              frag->canon.net.hdr.argus_dsrvl8.qual = 0;
                              frag->canon.net.hdr.argus_dsrvl8.len  = 1 + sizeof(struct ArgusFragSummary)/4;
                              frag->dsrs[ARGUS_FRAG_INDEX] = (struct ArgusDSRHeader *) &frag->canon.net.hdr;
                              frag->dsrindex |= 1U << ARGUS_FRAG_INDEX;

                              frag->canon.net.net_union.frag.parent = flow;

                              ArgusUpdateBasicFlow (model, frag, state);

                           } else {

/* 
   oops, here we've seen parts of the fragment and are just now seeing the 0 offset
   fragment, so need to move the frag from the general run queue and put it on this
   parent frag queue.

   Make sure it conforms to being a frag, and then proceed.
   If not just ignore.
*/
                              if (frag->canon.net.hdr.subtype == ARGUS_NETWORK_SUBTYPE_FRAG) {
                                 if (frag->status & ARGUS_RECORD_WRITTEN)
                                    ArgusZeroRecord(frag);
                                 frag->canon.net.hdr.argus_dsrvl8.qual |= ARGUS_FRAG_OUT_OF_ORDER;
                                 frag->canon.net.net_union.frag.parent = flow;

                                 if (frag->qhdr.queue != &flow->frag) {
                                    ArgusRemoveFromQueue(frag->qhdr.queue, &frag->qhdr, ARGUS_LOCK);
                                    ArgusAddToQueue(&flow->frag, &frag->qhdr, ARGUS_LOCK);
                                 }
                              }
                           }

                           if (ArgusUpdateFRAGState (model, frag, state, ETHERTYPE_IPV6))
                              ArgusDeleteObject (frag);
                           model->state = tstate;
                        }
                     }
                  }
               }
            }
            break;
         }
      }

   } else 
      retn = ArgusUpdateState (model, flow, state, update);

   if ((state == ARGUS_START) && ArgusGenerateStartRecords)
      ArgusSendFlowRecord(model, flow, ARGUS_START);

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusUpdateFlow (%p, %d) returning %p\n", flow, state, retn);
#endif 
   return (retn);
}

void
ArgusTallyStats (struct ArgusModelerStruct *model, struct ArgusFlowStruct *flow)
{
   struct ArgusMetricStruct *metric = (void *)flow->dsrs[ARGUS_METRIC_INDEX];
   int bytes = model->ArgusThisBytes;

   if (metric != NULL) { 
      if (model->ArgusSrc && model->ArgusSrc->ArgusGenerateLocality && !metric->src.pkts && !metric->dst.pkts)
         ArgusObserveLocality(model, flow);
      if (model->ArgusThisDir) 
         model->ArgusThisStats = &metric->src;
      else
         model->ArgusThisStats = &metric->dst;

      model->ArgusThisStats->pkts++;
      model->ArgusThisStats->bytes += bytes;
   }

   if (getArgusGeneratePacketSize(model)) {
      struct ArgusPacketSizeStruct *psize = (void *)flow->dsrs[ARGUS_PSIZE_INDEX];
      struct ArgusPacketSizeObject *tpsize;
      
      if (psize == NULL) {
         psize = &flow->canon.psize;
         memset (psize, 0, sizeof(*psize));
         psize->hdr.type     = ARGUS_PSIZE_DSR;
         psize->src.psizemin = 0xFFFF;
         psize->dst.psizemin = 0xFFFF;
         flow->dsrs[ARGUS_PSIZE_INDEX] = &flow->canon.psize.hdr;
         flow->dsrindex |= 1 << ARGUS_PSIZE_INDEX;
      }

      if (model->ArgusThisDir)
         tpsize = &psize->src;
      else
         tpsize = &psize->dst;

      if (bytes > 0) {
         if (bytes > tpsize->psizemax)
            tpsize->psizemax = bytes;
         if (bytes < tpsize->psizemin)
            tpsize->psizemin = bytes;

         if (getArgusGeneratePacketSizeHisto(model)) {
            int bin = 0;
            /* Bin 1 starts at 40 + 32 bytes; subsequent thresholds double
             * the size above the 40-byte baseline. Short packets use bin 0. */
            while (bin < 7 && bytes >= 40 + (32 << bin))
               bin++;
            tpsize->psize[bin]++;

            if (tpsize->psize[bin] >= 254) {
               for (int i = 0; i < 8; i++) {
                  if (tpsize->psize[i] > 1)
                     tpsize->psize[i] <<= 1;
	       }
            }
         }
      }
   }

   if (model->ArgusGenerateTime) {
      struct ArgusTimeStat  *ArgusThisTime;
      struct ArgusTimeStats *ArgusThisTimeStat;
      unsigned long long ArgusThisInterval, ArgusThisJitter, tout;
      struct timeval timeout;

      if (model->ArgusThisDir) {
         ArgusThisTime = &flow->stime;
      } else {
         ArgusThisTime = &flow->dtime;
      }

      if (model->ArgusInProtocol)
         ArgusThisTimeStat = &ArgusThisTime->act;
      else
         ArgusThisTimeStat = &ArgusThisTime->idle;

      if ((ArgusThisTime->lasttime.tv_sec  < model->ArgusGlobalTime.tv_sec) ||
         ((ArgusThisTime->lasttime.tv_sec == model->ArgusGlobalTime.tv_sec) &&
          (ArgusThisTime->lasttime.tv_usec < model->ArgusGlobalTime.tv_usec))) {

         if (ArgusThisTime->lasttime.tv_sec > 0) {
            if ((ArgusThisInterval = ArgusAbsTimeDiff (&model->ArgusGlobalTime, &ArgusThisTime->lasttime)) > 0) {
               timeout = *getArgusFarReportInterval (model);
               tout = timeout.tv_sec * (long long)ARGUS_FRACTION_TIME + timeout.tv_usec;

               if (tout > 0) {
                  if (ArgusThisInterval < (tout * 2)) {
                     ArgusThisJitter = ArgusThisInterval;
#if defined(ARGUS_NANOSECONDS)
                     ArgusThisJitter /= 1000;
#endif

                     if (ArgusThisTimeStat->minval > ArgusThisJitter)
                        ArgusThisTimeStat->minval = ArgusThisJitter;

                     if (ArgusThisTimeStat->maxval < ArgusThisJitter)
                        ArgusThisTimeStat->maxval = ArgusThisJitter;

                     ArgusThisTimeStat->sum     += ArgusThisJitter;
                     ArgusThisTimeStat->sumsqrd += ArgusThisJitter * ArgusThisJitter;
                     ArgusThisTimeStat->n++;
                  }
               }
            }
         }

         ArgusThisTime->lasttime.tv_sec  = model->ArgusGlobalTime.tv_sec;
         ArgusThisTime->lasttime.tv_usec = model->ArgusGlobalTime.tv_usec;
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusTallyStats (0x%x, 0x%x) returning\n", model, flow);
#endif 
}


void ArgusUpdateMACState (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char *);

void
ArgusUpdateMACState (struct ArgusModelerStruct *model, struct ArgusFlowStruct *flowstr, unsigned char *state)
{
   struct ArgusMacStruct *mac;
   struct ArgusMacPrpDirection *direction;

   (void)state;

   if ((model == NULL) || (flowstr == NULL) || !getArgusmflag(model) ||
        (model->ArgusThisPrp.rct.status == ARGUS_PRP_RCT_NONE))
      return;

   if ((mac = (struct ArgusMacStruct *)flowstr->dsrs[ARGUS_MAC_INDEX]) == NULL)
      return;

   mac->hdr.subtype = ARGUS_MAC_DSR_V2;
   mac->hdr.argus_dsrvl8.len = ARGUS_MAC_DSR_V2_LEN;

   if (model->ArgusThisDir) {
      mac->hdr.argus_dsrvl8.qual |= ARGUS_MAC_SRC_PRP;
      direction = &mac->src_prp;
   } else {
      mac->hdr.argus_dsrvl8.qual |= ARGUS_MAC_DST_PRP;
      direction = &mac->dst_prp;
   }

   if (model->ArgusThisPrp.rct.status == ARGUS_PRP_RCT_INVALID) {
      direction->flags |= ARGUS_MAC_PRP_MALFORMED_RCT;
   } else if (model->ArgusThisPrp.rct.status == ARGUS_PRP_RCT_VALID) {
      const struct ArgusPrpRctPacketState *rct = &model->ArgusThisPrp.rct;
      struct ArgusPrpPending *pending = &flowstr->prp_pending[!!model->ArgusThisDir];
      long long now = (long long)model->ArgusGlobalTime.tv_sec * 1000000;
#if defined(ARGUS_NANOSECONDS)
      now += model->ArgusGlobalTime.tv_usec / 1000;
#else
      now += model->ArgusGlobalTime.tv_usec;
#endif

      /* Pair only within one second of the first observation. A same-LAN
       * repeat does not refresh its timestamp or extend its lifetime. */
      if (pending->lan_id && pending->version == rct->version && pending->sequence == rct->sequence &&
          now >= pending->time_us && now - pending->time_us <= 1000000) {
         if (pending->lan_id != rct->lan_id) {
            long long delta = now - pending->time_us;
            direction->matched_pairs++;
            direction->skew_sum_us += (rct->lan_id == ARGUS_PRP_LAN_B_ID) ? delta : -delta;
            pending->lan_id = 0;
         }
      } else {
         pending->lan_id = rct->lan_id;
         pending->version = rct->version;
         pending->sequence = rct->sequence;
         pending->time_us = now;
      }

      if (model->ArgusThisPrp.rct.lan_id == ARGUS_PRP_LAN_A_ID) {
         direction->flags |= ARGUS_MAC_PRP_LAN_A;
         direction->lan_a.packets++;
      } else if (model->ArgusThisPrp.rct.lan_id == ARGUS_PRP_LAN_B_ID) {
         direction->flags |= ARGUS_MAC_PRP_LAN_B;
         direction->lan_b.packets++;
      }
   }

}


static void
ArgusMergePrpSupervisionClaim(struct ArgusPrpSupervisionObject *prp,
                              unsigned char *target, unsigned int flag,
                              const unsigned char *value)
{
   if (!(prp->flags & flag)) {
      bcopy(value, target, 6);
   } else if (bcmp(target, value, 6)) {
      prp->flags |= ARGUS_PRP_SUPERVISION_CLAIM_CONFLICT;
   }
}


static void
ArgusUpdatePrpSupervisionState(struct ArgusModelerStruct *model,
                               struct ArgusFlowStruct *flowstr)
{
   const struct ArgusPrpSupervisionPacketState *state;
   struct ArgusNetworkStruct *net;
   struct ArgusPrpSupervisionObject *prp;

   if ((model == NULL) || (flowstr == NULL) ||
       ((model->ArgusThisNetworkFlowType & 0xFFFF) != ETHERTYPE_PRP))
      return;

   state = &model->ArgusThisPrp.supervision;
   if (!(state->flags & ARGUS_PRP_SUPERVISION_PRESENT))
      return;

   net = (struct ArgusNetworkStruct *)flowstr->dsrs[ARGUS_NETWORK_INDEX];
   if (net == NULL) {
      net = &flowstr->canon.net;
      flowstr->dsrs[ARGUS_NETWORK_INDEX] = &net->hdr;
      flowstr->dsrindex |= 1 << ARGUS_NETWORK_INDEX;
   }

   if ((net->hdr.type != ARGUS_NETWORK_DSR) ||
       (net->hdr.subtype != ARGUS_NETWORK_SUBTYPE_PRP)) {
      memset(net, 0, sizeof(*net));
      net->hdr.type              = ARGUS_NETWORK_DSR;
      net->hdr.subtype           = ARGUS_NETWORK_SUBTYPE_PRP;
      net->hdr.argus_dsrvl8.qual = 0;
      net->hdr.argus_dsrvl8.len  = ARGUS_PRP_SUPERVISION_DSR_LEN;
   }

   prp = &net->net_union.prp;
   if (state->flags & ARGUS_PRP_SUPERVISION_VALID) {
      if (!(prp->flags & ARGUS_PRP_SUPERVISION_VALID)) {
         prp->version = state->version;
         prp->path = state->path;
      } else if ((prp->version != state->version) ||
                 (prp->path != state->path)) {
         prp->flags |= ARGUS_PRP_SUPERVISION_CLAIM_CONFLICT;
      }
   }

   if (state->node_mode != 0) {
      if (prp->node_mode == 0)
         prp->node_mode = state->node_mode;
      else if (prp->node_mode != state->node_mode)
         prp->flags |= ARGUS_PRP_SUPERVISION_CLAIM_CONFLICT;
   }

   /* The supervision sequence is deliberately independent of the RCT.  It
    * changes per announcement, so retain the most recently observed value. */
   if (state->flags & ARGUS_PRP_SUPERVISION_HAS_SEQUENCE)
      prp->sequence = state->sequence;

   if (state->flags & ARGUS_PRP_SUPERVISION_REPORTER)
      ArgusMergePrpSupervisionClaim(prp, prp->reporter,
                                    ARGUS_PRP_SUPERVISION_REPORTER,
                                    state->reporter);
   if (state->flags & ARGUS_PRP_SUPERVISION_NODE_A)
      ArgusMergePrpSupervisionClaim(prp, prp->node_a,
                                    ARGUS_PRP_SUPERVISION_NODE_A,
                                    state->node_a);
   if (state->flags & ARGUS_PRP_SUPERVISION_NODE_B)
      ArgusMergePrpSupervisionClaim(prp, prp->node_b,
                                    ARGUS_PRP_SUPERVISION_NODE_B,
                                    state->node_b);
   if (state->flags & ARGUS_PRP_SUPERVISION_REDBOX)
      ArgusMergePrpSupervisionClaim(prp, prp->redbox,
                                    ARGUS_PRP_SUPERVISION_REDBOX,
                                    state->redbox);
   if (state->flags & ARGUS_PRP_SUPERVISION_VDAN)
      ArgusMergePrpSupervisionClaim(prp, prp->vdan,
                                    ARGUS_PRP_SUPERVISION_VDAN,
                                    state->vdan);

   /* Fixed fields make this a bounded report-window summary.  Claim bytes are
    * retained only for the first value in each role; a later distinct value
    * is represented by the conflict bit for client-side inventory handling. */
   prp->flags |= state->flags;
}


int ArgusUpdateICMPState (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char *);
int ArgusUpdateICMPv6State (struct ArgusModelerStruct *, struct ArgusFlowStruct *, unsigned char *);

struct ArgusFlowStruct *
ArgusUpdateState (struct ArgusModelerStruct *model, struct ArgusFlowStruct *flowstr, unsigned char state, unsigned char update)
{
   struct ArgusFlowStruct *retn = flowstr;
   struct ArgusSystemFlow *flow;
   unsigned short proto;
   unsigned char ip_p;

   if ((flowstr->status & 0xF0) == 0) {
      flowstr->status |= state & 0xF0; 
   } else {
      switch (state & 0xF0) {
         case ARGUS_START:
         case ARGUS_STOP:
         case ARGUS_TIMEOUT:
         case ARGUS_SHUTDOWN:
         case ARGUS_CLOSED:
         case ARGUS_ERROR:
            flowstr->status &= ~0xF0;
            flowstr->status |= state & 0xF0; 
            break;
      }
   }

   ArgusUpdatePrpSupervisionState(model, flowstr);

   flow = (struct ArgusSystemFlow *) flowstr->dsrs[ARGUS_FLOW_INDEX];

   switch (proto = (model->ArgusThisNetworkFlowType & 0xFFFF)) {
      case ETHERTYPE_IPV6: 
      case ETHERTYPE_IP: {
         if (proto == ETHERTYPE_IPV6)
            ip_p = flow->ipv6_flow.ip_p;
         else
            ip_p = flow->ip_flow.ip_p;
            
         if (model->ArgusThisFlow->hdr.argus_dsrvl8.qual & ARGUS_FRAGMENT) {
            ArgusUpdateMACState(model, flowstr, &state);
            ArgusTallyStats (model, flowstr);
            if (ArgusUpdateFRAGState (model, flowstr, state, proto)) {
               ArgusDeleteObject(flowstr);
               return(NULL);
            }

         } else {
            switch (ip_p) {
               case IPPROTO_TCP: {
                  struct tcphdr *tcp = (void *)model->ArgusThisUpHdr;
                  int available = ArgusAvailableBytes(model, model->ArgusThisUpHdr);
                  if (available < (int)sizeof(*tcp) || tcp->th_off * 4 < (int)sizeof(*tcp) ||
                      tcp->th_off * 4 > available) {
                     /* No verified application boundary; retain basic packet accounting. */
                     model->ArgusThisLength = model->ArgusSnapLength = 0;
                     break;
                  }
                  if (model->ArgusKeyStroke.status)
                     ArgusTCPKeystroke(model, flowstr, &state);

                  ArgusUpdateTCPState (model, flowstr, &state);

                  if (flowstr->timeout != model->ArgusTCPTimeout)
                     flowstr->timeout = model->ArgusTCPTimeout;
                  break;
               }

               case IPPROTO_ICMP:
                  ArgusUpdateICMPState (model, flowstr, &state);
                  if (flowstr->timeout != model->ArgusICMPTimeout)
                     flowstr->timeout = model->ArgusICMPTimeout;
                  break;

               case IPPROTO_ICMPV6:
                  ArgusUpdateICMPv6State (model, flowstr, &state);
                  if (flowstr->timeout != model->ArgusICMPTimeout)
                     flowstr->timeout = model->ArgusICMPTimeout;
                  break;

               case IPPROTO_IGMP:
                  flowstr->timeout = model->ArgusIGMPTimeout;
                  break;

               case IPPROTO_UDP:
                  ArgusUpdateUDPState (model, flowstr, &state);
                  flowstr->timeout = model->ArgusIPTimeout;
                  break;

               case IPPROTO_ESP:
                  ArgusUpdateESPState (model, flowstr, &state);
                  flowstr->timeout = model->ArgusIPTimeout;
                  break;

               default:
                  flowstr->timeout = model->ArgusIPTimeout;
                  break;
            }
         }
         break;
      }
      
      case ETHERTYPE_ARP:
      case ETHERTYPE_REVARP: 
         ArgusUpdateArpState (model, flowstr, &state);
         break;

      default:
         break;
   }

   if (update) {
      if (!(model->ArgusThisFlow->hdr.argus_dsrvl8.qual & ARGUS_FRAGMENT)) {
         ArgusUpdateMACState(model, flowstr, &state);
         ArgusTallyStats (model, flowstr);
      }

      ArgusUpdateAppState (model, flowstr, state); 
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusUpdateState (%p, %d) returning %d\n", flowstr, state, retn);
#endif 

   return (retn);
}


/*
    ArgusGenerateRecord
    Build the contiguous argus output record for output.
    Struct ArgusRecord is really just an array of 32-bit values, so lets build
    it that way to deal with 32 and 64-bit machines. 
*/

struct ArgusRecord *
ArgusGenerateRecord (struct ArgusModelerStruct *model, struct ArgusRecordStruct *rec,
                    unsigned char state, struct ArgusRecord *retn)
{

   if (rec) {
      switch (rec->hdr.type & 0xF0) {
         case ARGUS_FAR:
         case ARGUS_EVENT:
         case ARGUS_NETFLOW: {
            unsigned int ind, dsrindex, *dsrptr;
            int i, x, len = 0, dsrlen = 1;
            struct ArgusDSRHeader *dsr;

            bcopy ((char *)&rec->hdr, (char *)&retn->hdr, sizeof(retn->hdr));
            dsrptr = (unsigned int *)&retn->ar_un.far;

            dsrindex = rec->dsrindex;

            for (i = 0, ind = 1; (dsrindex && (i < ARGUSMAXDSRTYPE)); i++, ind <<= 1) {
               if ((dsr = rec->dsrs[i]) != NULL) {
                  len = ((dsr->type & 0x80) ? 1 : 
                        ((dsr->type == ARGUS_DATA_DSR) ? dsr->argus_dsrvl16.len :
                                                         dsr->argus_dsrvl8.len  ));
                  switch (i) {
                     default:
                        for (x = 0; x < len; x++)
                           *dsrptr++ = ((unsigned int *)rec->dsrs[i])[x];
                        break;

                     case ARGUS_CONTEXT_INDEX:
                        for (x = 0; x < len; x++)
                           *dsrptr++ = ((unsigned int *)rec->dsrs[i])[x];
                        break;

                     case ARGUS_GRE_INDEX:
                        for (x = 0; x < len; x++)
                           *dsrptr++ = ((unsigned int *)rec->dsrs[i])[x];
                        break;

                     case ARGUS_GENEVE_INDEX:
                        for (x = 0; x < len; x++)
                           *dsrptr++ = ((unsigned int *)rec->dsrs[i])[x];
                        break;

                     case ARGUS_VXLAN_INDEX:
                        for (x = 0; x < len; x++)
                           *dsrptr++ = ((unsigned int *)rec->dsrs[i])[x];
                        break;

                     case ARGUS_FLOW_HASH_INDEX:
                        for (x = 0; x < len; x++)
                           *dsrptr++ = ((unsigned int *)rec->dsrs[i])[x];
                        break;


                     case ARGUS_TRANSPORT_INDEX: {
                        const struct ArgusTransportStruct *trans = (const struct ArgusTransportStruct *)dsr;
                        struct ArgusDSRHeader header = trans->hdr;
                        int tlen = 0;

                        switch (trans->hdr.argus_dsrvl8.qual & ~ARGUS_TYPE_INTERFACE) {
                           /* ARGUS_TYPE_STRING kept at 4 bytes intentionally,
                            * for V3 wire compatibility -- see setArgusID() in
                            * ArgusSource.c for the corresponding note. */
                           case ARGUS_TYPE_STRING: 
                           case ARGUS_TYPE_INT:    
                           case ARGUS_TYPE_IPV4:   
                              tlen = 4;
                              break;
                           case ARGUS_TYPE_IPV6:   
                           case ARGUS_TYPE_UUID:
                              tlen = 16;
                           break;
                        }

                        len = 1 + (tlen / 4) + ((trans->hdr.argus_dsrvl8.qual & ARGUS_TYPE_INTERFACE) ? 1 : 0)
                                             + ((trans->hdr.subtype           & ARGUS_SEQ) ? 1 : 0);

                        /* The queued header can predate the interface and sequence.
                         * Copy the final wire header without aliasing it as an int. */
                        header.argus_dsrvl8.len = len;
                        memcpy(dsrptr++, &header, sizeof(header));
                        memcpy(dsrptr, &trans->srcid.a_un, tlen);
                        dsrptr += tlen / 4;

                        if (trans->hdr.argus_dsrvl8.qual & ARGUS_TYPE_INTERFACE) {
                           bcopy(&trans->srcid.inf, dsrptr++, sizeof(trans->srcid.inf));
                        }

                        if (trans->hdr.subtype & ARGUS_SEQ)
                           *dsrptr++ = trans->seqnum;
                        break;
                     }

                     case ARGUS_FLOW_INDEX: {
                        switch (dsr->subtype) {
                           case ARGUS_FLOW_ARP:
                              switch (dsr->argus_dsrvl8.qual & 0x1F) {
                                 case ARGUS_TYPE_RARP: {
                                    struct ArgusRarpFlow *rarp = &((struct ArgusFlow *)dsr)->flow_un.rarp;
                                    dsr->argus_dsrvl8.len = 4 + ((rarp->hln * 2) + 3)/4;
                                    len = dsr->argus_dsrvl8.len;

                                    dsrptr[0] = ((unsigned int *)dsr)[0];
                                    dsrptr[1] = ((unsigned int *)dsr)[1];
                                    dsrptr[2] = ((unsigned int *)dsr)[2];
                                    dsrptr[3] = ((unsigned int *)dsr)[3];

                                    bcopy (&rarp->shaddr, &((char *)&dsrptr[4])[0],         rarp->hln);
                                    bcopy (&rarp->dhaddr, &((char *)&dsrptr[4])[rarp->hln], rarp->hln);
                                    dsrptr += dsr->argus_dsrvl8.len;
                                    break;
                                 }

                                 case ARGUS_TYPE_ARP: {
                                    struct ArgusArpFlow *arp = &((struct ArgusFlow *)dsr)->flow_un.arp;
                                    /* Header and fixed ARP fields occupy five words. */
                                    dsr->argus_dsrvl8.len = 5 + (arp->hln + 3)/4;
                                    len = dsr->argus_dsrvl8.len;

                                    dsrptr[0] = ((unsigned int *)dsr)[0];
                                    dsrptr[1] = ((unsigned int *)dsr)[1];
                                    dsrptr[2] = ((unsigned int *)dsr)[2];
                                    dsrptr[3] = ((unsigned int *)dsr)[3];
                                    dsrptr[4] = ((unsigned int *)dsr)[4];
                                    if (arp->hln % 4)
                                       dsrptr[len - 1] = 0;
                                    bcopy (&arp->haddr,  &((char *)&dsrptr[5])[0], arp->hln);
                                    dsrptr += dsr->argus_dsrvl8.len;
                                    break;
                                 }
                              }  
                              break;

                           default:
                              for (x = 0; x < len; x++)
                                 *dsrptr++ = ((unsigned int *)rec->dsrs[i])[x];
                              break;
                        }
                        break;
                     }

                     case ARGUS_NETWORK_INDEX: {
                        switch (dsr->subtype) {
                           case ARGUS_NETWORK_SUBTYPE_FRAG: {
                              const struct ArgusFragObject *frag = &rec->canon.net.net_union.frag;
                              struct ArgusFragSummary summary = {frag->fragnum, frag->frag_id,
                                 frag->totlen, frag->currlen, frag->maxfraglen, 0};
                              memcpy(dsrptr, dsr, sizeof(*dsr));
                              memcpy(dsrptr + 1, &summary, sizeof(summary));
                              dsrptr += len;
                              break;
                           }
                           case ARGUS_TCP_INIT: {
                              struct ArgusNetworkStruct *net = (struct ArgusNetworkStruct *)rec->dsrs[i];
                              struct ArgusTCPObject *tobj = &net->net_union.tcp;
                              struct ArgusTCPInitStatus *tcp = (void *)(dsrptr + 1);
                              *dsrptr       = *(unsigned int *)&net->hdr;
                              tcp->status   = tobj->status;
                              tcp->seqbase  = tobj->src.seqbase;
                              tcp->options  = tobj->options;
                              tcp->flags    = tobj->src.flags;
                              tcp->winshift = tobj->src.winshift;
                              tcp->maxseg   = tobj->src.maxseg;
                              dsrptr       += len;
                              break;
                           }

                           case ARGUS_TCP_STATUS: {
                              struct ArgusNetworkStruct *net = (struct ArgusNetworkStruct *)rec->dsrs[i];
                              struct ArgusTCPObject *tobj = &net->net_union.tcp;
                              struct ArgusTCPStatus *tcp = (struct ArgusTCPStatus *)(dsrptr + 1);
                              *dsrptr     = *(unsigned int *)&net->hdr;
                              tcp->status = tobj->status;
                              tcp->src    = tobj->src.flags;
                              tcp->dst    = tobj->dst.flags;
                              bzero(&tcp->pad, sizeof(tcp->pad));
                              dsrptr     += len;
                              break;
                           }

                           default: {
/*
                              struct ArgusNetworkStruct *net = (struct ArgusNetworkStruct *)rec->dsrs[i];
                              struct ArgusTCPObject *tobj = &net->net_union.tcp;

                              if (tobj->status & ARGUS_DUPLICATES) {
*/
                                 for (x = 0; x < len; x++)
                                    *dsrptr++ = ((unsigned int *)rec->dsrs[i])[x];
/*
                              } else {
                                 unsigned int *iptr;
                                 int dlen = ((sizeof(struct ArgusTCPObjectMetrics) - 4) + 3)/4;

                                 len = 2 * dlen + 6;
                                 rec->dsrs[i]->argus_dsrvl8.len = len;

                                 for (x = 0; x < 6; x++)
                                    *dsrptr++ = ((unsigned int *)rec->dsrs[i])[x];

                                 iptr = (unsigned int *) &tobj->src;
                                 for (x = 0; x < dlen; x++)
                                    *dsrptr++ = *iptr++;

                                 iptr = (unsigned int *) &tobj->dst;
                                 for (x = 0; x < dlen; x++)
                                    *dsrptr++ = *iptr++;
                              } 
*/
                              break;
                           }
                        }
                        break;
                     }

                     case ARGUS_TIME_INDEX: {
                        struct ArgusTimeObject *dtime = (struct ArgusTimeObject *) dsr;
                        struct ArgusTime *mint, *maxt;
                        unsigned char subtype = 0;
                        unsigned char tlen = 1;

                        if (model->ArgusReportAllTime) {
                           if (dtime->src.start.tv_sec) {
                              subtype |= ARGUS_TIME_SRC_START;
                              tlen += 2;
                           }
                           if (dtime->src.end.tv_sec) {
                              subtype |= ARGUS_TIME_SRC_END;
                              tlen += 2;
                           }
                           if (dtime->dst.start.tv_sec) {
                              subtype |= ARGUS_TIME_DST_START;
                              tlen += 2;
                           }
                           if (dtime->dst.end.tv_sec) {
                              subtype |= ARGUS_TIME_DST_END;
                              tlen += 2;
                           }

                           dtime->hdr.argus_dsrvl8.len = tlen;
                           dtime->hdr.subtype &= ~(0x78);
                           dtime->hdr.subtype |= subtype;

                           *dsrptr++ = ((unsigned int *)rec->dsrs[i])[0];

                           for (x = 0; x < 4; x++) {
                              if (subtype & (ARGUS_TIME_SRC_START << x)) {
                                 switch (ARGUS_TIME_SRC_START << x) {
                                    case ARGUS_TIME_SRC_START:
                                       *dsrptr++ = dtime->src.start.tv_sec;
                                       *dsrptr++ = dtime->src.start.tv_usec;
                                       break;
                                    case ARGUS_TIME_SRC_END:
                                       *dsrptr++ = dtime->src.end.tv_sec;
                                       *dsrptr++ = dtime->src.end.tv_usec;
                                       break;
                                    case ARGUS_TIME_DST_START:
                                       *dsrptr++ = dtime->dst.start.tv_sec;
                                       *dsrptr++ = dtime->dst.start.tv_usec;
                                       break;
                                    case ARGUS_TIME_DST_END:
                                       *dsrptr++ = dtime->dst.end.tv_sec;
                                       *dsrptr++ = dtime->dst.end.tv_usec;
                                       break;
                                 }
                              }
                           }
                           len = tlen;

                        } else {
                           struct ArgusTime tmax = {0, 0}, tmin = {0xEFFFFFFF,0};
                           struct ArgusTime *atime;

                           for (x = 0; x < 4; x++) {
                              switch (ARGUS_TIME_SRC_START << x) {
                                 case ARGUS_TIME_SRC_START: atime = &dtime->src.start; break;
                                 case ARGUS_TIME_SRC_END:   atime = &dtime->src.end; break;
                                 case ARGUS_TIME_DST_START: atime = &dtime->dst.start; break;
                                 case ARGUS_TIME_DST_END:   atime = &dtime->dst.end; break;
                              }

                              if (atime->tv_sec) {
                                 if ((tmax.tv_sec  < atime->tv_sec)  ||
                                    ((tmax.tv_sec == atime->tv_sec) &&
                                     (tmax.tv_usec < atime->tv_usec))) {
                                    tmax  = *atime;
                                 }

                                 if ((tmin.tv_sec  > atime->tv_sec) ||
                                    ((tmin.tv_sec == atime->tv_sec) &&
                                     (tmin.tv_sec  > atime->tv_sec))) {
                                    tmin  = *atime;
                                 }
                              }
                           }

                           maxt = &tmax;
                           mint = &tmin;

                           if ((maxt->tv_sec  != mint->tv_sec) ||
                              ((maxt->tv_sec  == mint->tv_sec) &&
                               (maxt->tv_usec != mint->tv_usec))) {
                              dsr->argus_dsrvl8.len = 5;
                              len = 5;
                           } else {
                              dsr->argus_dsrvl8.len = 3;
                              len = 3;
                           }

                           /* This function confuses the gcc optimizer.
                            * Access this memory (subtype) before
                            * serialization below so that the resulting
                            * packet has the correct contents.
                            */
                           dtime->hdr.subtype &= ~(0x78);

                           *dsrptr++ = ((unsigned int *)rec->dsrs[i])[0];
                           *dsrptr++ = mint->tv_sec;
                           *dsrptr++ = mint->tv_usec;
                           if (len == 5) {
                              *dsrptr++ = maxt->tv_sec;
                              *dsrptr++ = maxt->tv_usec;
                           }
                        }
                        break;
                     }

                     case ARGUS_METRIC_INDEX: {
                        struct ArgusMetricStruct *metric = (struct ArgusMetricStruct *) dsr;
                        unsigned char type = 0;

                        if ((metric->src.pkts + metric->dst.pkts) > 0) {
                           if (metric->src.pkts && metric->dst.pkts) {
                              if ((0xFF >= metric->src.pkts)  && (0xFF >= metric->dst.pkts) &&
                                  (0xFF >= metric->src.bytes) && (0xFF >= metric->dst.bytes))
                                 type = ARGUS_SRCDST_BYTE;
                              else
                              if ((0xFFFF >= metric->src.bytes) && (0xFFFF >= metric->dst.bytes))
                                 type = ARGUS_SRCDST_SHORT;
                              else
                              if ((0xFFFFFFFF >= metric->src.bytes) && (0xFFFFFFFF >= metric->dst.bytes))
                                 type = ARGUS_SRCDST_INT;
                              else
                                 type = ARGUS_SRCDST_LONGLONG;

                           } else {
                              if (metric->src.pkts) {
                                 if (0xFFFF >= metric->src.bytes)
                                    type = ARGUS_SRC_SHORT;
                                 else
                                 if (0xFFFFFFFF >= metric->src.bytes)
                                    type = ARGUS_SRC_INT;
                                 else
                                    type = ARGUS_SRC_LONGLONG;
                              } else {
                                 if (0xFFFF >= metric->dst.bytes)
                                    type = ARGUS_DST_SHORT;
                                 else
                                 if (0xFFFFFFFF >= metric->dst.bytes)
                                    type = ARGUS_DST_INT;
                                 else
                                    type = ARGUS_DST_LONGLONG;
                              }
                           }
                        }

                        dsr = (struct ArgusDSRHeader *)dsrptr;
                        dsr->type    = ARGUS_METER_DSR;

                        if (getArgusAflag(model) && (metric->src.appbytes || metric->dst.appbytes)) {
                           dsr->subtype = ARGUS_METER_PKTS_BYTES_APP;
                           switch (type) {
                              case ARGUS_SRCDST_BYTE:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 3;
                                 ((unsigned char *)(dsr + 1))[0] = (unsigned char) metric->src.pkts;
                                 ((unsigned char *)(dsr + 1))[1] = (unsigned char) metric->src.bytes;
                                 ((unsigned char *)(dsr + 1))[2] = (unsigned char) metric->src.appbytes;
                                 ((unsigned char *)(dsr + 1))[3] = (unsigned char) metric->dst.pkts;
                                 ((unsigned char *)(dsr + 1))[4] = (unsigned char) metric->dst.bytes;
                                 ((unsigned char *)(dsr + 1))[5] = (unsigned char) metric->dst.appbytes;
                                 break;
                              case ARGUS_SRCDST_SHORT:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 4;
                                 ((unsigned short *)(dsr + 1))[0] = ((unsigned short) metric->src.pkts);
                                 ((unsigned short *)(dsr + 1))[1] = ((unsigned short) metric->src.bytes);
                                 ((unsigned short *)(dsr + 1))[2] = ((unsigned short) metric->src.appbytes);
                                 ((unsigned short *)(dsr + 1))[3] = ((unsigned short) metric->dst.pkts);
                                 ((unsigned short *)(dsr + 1))[4] = ((unsigned short) metric->dst.bytes);
                                 ((unsigned short *)(dsr + 1))[5] = ((unsigned short) metric->dst.appbytes);
                                 break;
                              case ARGUS_SRCDST_INT:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 7;
                                 ((unsigned int *)(dsr + 1))[0] = ((unsigned int) metric->src.pkts);
                                 ((unsigned int *)(dsr + 1))[1] = ((unsigned int) metric->src.bytes);
                                 ((unsigned int *)(dsr + 1))[2] = ((unsigned int) metric->src.appbytes);
                                 ((unsigned int *)(dsr + 1))[3] = ((unsigned int) metric->dst.pkts);
                                 ((unsigned int *)(dsr + 1))[4] = ((unsigned int) metric->dst.bytes);
                                 ((unsigned int *)(dsr + 1))[5] = ((unsigned int) metric->dst.appbytes);
                                 break;
                              case ARGUS_SRCDST_LONGLONG: {
                                 long long *dptr = (void *)(dsr + 1);
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 13;
                                 bcopy(&metric->src.pkts,     dptr++, sizeof(*dptr));
                                 bcopy(&metric->src.bytes,    dptr++, sizeof(*dptr));
                                 bcopy(&metric->src.appbytes, dptr++, sizeof(*dptr));
                                 bcopy(&metric->dst.pkts,     dptr++, sizeof(*dptr));
                                 bcopy(&metric->dst.bytes,    dptr++, sizeof(*dptr));
                                 bcopy(&metric->dst.appbytes, dptr++, sizeof(*dptr));
                                 break;
                              }
                              case ARGUS_SRC_BYTE: {
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 2;
                                 ((unsigned char *)(dsr + 1))[0] = ((unsigned char) metric->src.pkts);
                                 ((unsigned char *)(dsr + 1))[1] = ((unsigned char) metric->src.bytes);
                                 ((unsigned char *)(dsr + 1))[2] = ((unsigned char) metric->src.appbytes);
                                 break;
                              }
                              case ARGUS_SRC_SHORT: {
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 3;
                                 ((unsigned short *)(dsr + 1))[0] = ((unsigned short) metric->src.pkts);
                                 ((unsigned short *)(dsr + 1))[1] = ((unsigned short) metric->src.bytes);
                                 ((unsigned short *)(dsr + 1))[2] = ((unsigned short) metric->src.appbytes);
                                 break;
                              }
                              case ARGUS_SRC_INT:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 4;
                                 ((unsigned int *)(dsr + 1))[0] = ((unsigned int) metric->src.pkts);
                                 ((unsigned int *)(dsr + 1))[1] = ((unsigned int) metric->src.bytes);
                                 ((unsigned int *)(dsr + 1))[2] = ((unsigned int) metric->src.appbytes);
                                 break;
                              case ARGUS_SRC_LONGLONG: {
                                 long long *dptr = (void *)(dsr + 1);
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 7;
                                 bcopy(&metric->src.pkts,     dptr++, sizeof(*dptr));
                                 bcopy(&metric->src.bytes,    dptr++, sizeof(*dptr));
                                 bcopy(&metric->src.appbytes, dptr++, sizeof(*dptr));
                                 break;
                              }

                              case ARGUS_DST_BYTE:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 2;
                                 ((unsigned char *)(dsr + 1))[0] = ((unsigned char) metric->dst.pkts);
                                 ((unsigned char *)(dsr + 1))[1] = ((unsigned char) metric->dst.bytes);
                                 ((unsigned char *)(dsr + 1))[2] = ((unsigned char) metric->dst.appbytes);
                                 break;
                              case ARGUS_DST_SHORT:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 3;
                                 ((unsigned short *)(dsr + 1))[0] = ((unsigned short) metric->dst.pkts);
                                 ((unsigned short *)(dsr + 1))[1] = ((unsigned short) metric->dst.bytes);
                                 ((unsigned short *)(dsr + 1))[2] = ((unsigned short) metric->dst.appbytes);
                                 break;
                              case ARGUS_DST_INT:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 4;
                                 ((unsigned int *)(dsr + 1))[0] = ((unsigned int) metric->dst.pkts);
                                 ((unsigned int *)(dsr + 1))[1] = ((unsigned int) metric->dst.bytes);
                                 ((unsigned int *)(dsr + 1))[2] = ((unsigned int) metric->dst.appbytes);
                                 break;
                              case ARGUS_DST_LONGLONG: {
                                 long long *dptr = (void *)(dsr + 1);
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 7;
                                 bcopy(&metric->dst.pkts,     dptr++, sizeof(*dptr));
                                 bcopy(&metric->dst.bytes,    dptr++, sizeof(*dptr));
                                 bcopy(&metric->dst.appbytes, dptr++, sizeof(*dptr));
                                 break;
                              }
                           }
                        } else {
                           dsr->subtype = ARGUS_METER_PKTS_BYTES;
                           switch (type) {
                              case ARGUS_SRCDST_BYTE:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 2;
                                 ((unsigned char *)(dsr + 1))[0] = (unsigned char) metric->src.pkts;
                                 ((unsigned char *)(dsr + 1))[1] = (unsigned char) metric->src.bytes;
                                 ((unsigned char *)(dsr + 1))[2] = (unsigned char) metric->dst.pkts;
                                 ((unsigned char *)(dsr + 1))[3] = (unsigned char) metric->dst.bytes;
                                 break;
                              case ARGUS_SRCDST_SHORT:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 3;
                                 ((unsigned short *)(dsr + 1))[0] = ((unsigned short) metric->src.pkts);
                                 ((unsigned short *)(dsr + 1))[1] = ((unsigned short) metric->src.bytes);
                                 ((unsigned short *)(dsr + 1))[2] = ((unsigned short) metric->dst.pkts);
                                 ((unsigned short *)(dsr + 1))[3] = ((unsigned short) metric->dst.bytes);
                                 break;
                              case ARGUS_SRCDST_INT:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 5;
                                 ((unsigned int *)(dsr + 1))[0] = ((unsigned int) metric->src.pkts);
                                 ((unsigned int *)(dsr + 1))[1] = ((unsigned int) metric->src.bytes);
                                 ((unsigned int *)(dsr + 1))[2] = ((unsigned int) metric->dst.pkts);
                                 ((unsigned int *)(dsr + 1))[3] = ((unsigned int) metric->dst.bytes);
                                 break;
                              case ARGUS_SRCDST_LONGLONG: {
                                 long long *dptr = (void *)(dsr + 1);
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 9;
                                 bcopy(&metric->src.pkts,     dptr++, sizeof(*dptr));
                                 bcopy(&metric->src.bytes,    dptr++, sizeof(*dptr));
                                 bcopy(&metric->dst.pkts,     dptr++, sizeof(*dptr));
                                 bcopy(&metric->dst.bytes,    dptr++, sizeof(*dptr));
                                 break;
                              }
                              case ARGUS_SRC_SHORT: {
                                 unsigned short value;
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 2;
                                 value = metric->src.pkts;
                                 ((unsigned short *)(dsr + 1))[0] = value;
                                 value = metric->src.bytes;
                                 ((unsigned short *)(dsr + 1))[1] = value;
                                 break;
                              }
                              case ARGUS_SRC_INT:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 3;
                                 ((unsigned int *)(dsr + 1))[0] = ((unsigned int) metric->src.pkts);
                                 ((unsigned int *)(dsr + 1))[1] = ((unsigned int) metric->src.bytes);
                                 break;
                              case ARGUS_SRC_LONGLONG: {
                                 long long *dptr = (void *)(dsr + 1);
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 5;
                                 bcopy(&metric->src.pkts,     dptr++, sizeof(*dptr));
                                 bcopy(&metric->src.bytes,    dptr++, sizeof(*dptr));
                                 break;
                              }
                              case ARGUS_DST_SHORT:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 2;
                                 ((unsigned short *)(dsr + 1))[0] = ((unsigned short) metric->dst.pkts);
                                 ((unsigned short *)(dsr + 1))[1] = ((unsigned short) metric->dst.bytes);
                                 break;
                              case ARGUS_DST_INT:
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 3;
                                 ((unsigned int *)(dsr + 1))[0] = ((unsigned int) metric->dst.pkts);
                                 ((unsigned int *)(dsr + 1))[1] = ((unsigned int) metric->dst.bytes);
                                 break;
                              case ARGUS_DST_LONGLONG: {
                                 long long *dptr = (void *)(dsr + 1);
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 5;
                                 bcopy(&metric->dst.pkts,     dptr++, sizeof(*dptr));
                                 bcopy(&metric->dst.bytes,    dptr++, sizeof(*dptr));
                                 break;
                              }
                           }
                        }
                        len     = dsr->argus_dsrvl8.len;
                        dsrptr += len;
                        break;
                     }

                     case ARGUS_PSIZE_INDEX: {
                        struct ArgusPacketSizeStruct *psize  = (struct ArgusPacketSizeStruct *) dsr;
                        unsigned char type = 0;

                        if ((psize->src.psizemax > 0) && (psize->dst.psizemax > 0))
                           type = ARGUS_SRCDST_SHORT;
                        else
                        if (psize->src.psizemax > 0)
                           type = ARGUS_SRC_SHORT;
                        else
                        if (psize->dst.psizemax > 0)
                           type = ARGUS_DST_SHORT;

                        if (type) {
                           unsigned char value = 0, tmp = 0, *ptr;
                           int max, i;

                           dsr = (struct ArgusDSRHeader *)dsrptr;
                           dsr->type    = ARGUS_PSIZE_DSR;
                           dsr->subtype = 0;

                           switch (type) {
                              case ARGUS_SRCDST_SHORT:
                                 dsr->subtype = ARGUS_PSIZE_SRC_MAX_MIN | ARGUS_PSIZE_DST_MAX_MIN;
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 3;
                                 ((unsigned short *)(dsr + 1))[0] = psize->src.psizemin;
                                 ((unsigned short *)(dsr + 1))[1] = psize->src.psizemax;
                                 ((unsigned short *)(dsr + 1))[2] = psize->dst.psizemin;
                                 ((unsigned short *)(dsr + 1))[3] = psize->dst.psizemax;
                                 break;

                              case ARGUS_SRC_SHORT:
                                 dsr->subtype = ARGUS_PSIZE_SRC_MAX_MIN;
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 2;
                                 ((unsigned short *)(dsr + 1))[0] = psize->src.psizemin;
                                 ((unsigned short *)(dsr + 1))[1] = psize->src.psizemax;
                                 break;

                              case ARGUS_DST_SHORT:
                                 dsr->subtype = ARGUS_PSIZE_DST_MAX_MIN;
                                 dsr->argus_dsrvl8.qual = type;
                                 dsr->argus_dsrvl8.len = 2;
                                 ((unsigned short *)(dsr + 1))[0] = psize->dst.psizemin;
                                 ((unsigned short *)(dsr + 1))[1] = psize->dst.psizemax;
                                 break;

                              default:
                                 break;
                           }

                           if (getArgusGeneratePacketSizeHisto(model)) {
                              if (dsr->subtype & ARGUS_PSIZE_SRC_MAX_MIN) {
                                 ptr = (unsigned char *)(dsr + dsr->argus_dsrvl8.len);
                                 dsr->subtype |= ARGUS_PSIZE_HISTO;

                                 dsr->argus_dsrvl8.len++;
                                 *((unsigned int *)(dsr + dsr->argus_dsrvl8.len)) = 0;

                                 for (i = 0, max = 0; i < 8; i++)
                                    if (max < psize->src.psize[i])
                                       max = psize->src.psize[i];

                                 for (i = 0; i < 8; i++) {
                                    if ((tmp = psize->src.psize[i])) {
                                       if (i & 0x01) {
                                          if (max > 15)
                                            tmp = ((tmp * 15)/max);
                                          if (!tmp) tmp++;
                                          value |= tmp;
                                          *ptr++ = value;
                                       } else {
                                          if (max > 15)
                                            tmp = ((tmp * 15)/max);
                                          if (!tmp) tmp++;
                                          value = (tmp << 4);
                                       }
                                    } else {
                                       if (i & 0x01) {
                                          value &= 0xF0;
                                          *ptr++ = value;
                                       } else {
                                          value = 0;
                                       }
                                    }
                                 }
                              }

                              if (dsr->subtype & ARGUS_PSIZE_DST_MAX_MIN) {
                                 ptr = (unsigned char *)(dsr + dsr->argus_dsrvl8.len);

                                 dsr->subtype |= ARGUS_PSIZE_HISTO;

                                 dsr->argus_dsrvl8.len++;
                                 *((unsigned int *)(dsr + dsr->argus_dsrvl8.len)) = 0;

                                 for (i = 0, max = 0; i < 8; i++)
                                    if (max < psize->dst.psize[i])
                                       max = psize->dst.psize[i];

                                 for (i = 0; i < 8; i++) {
                                    if ((tmp = psize->dst.psize[i])) {
                                       if (i & 0x01) {
                                          if (max > 15)
                                            tmp = ((tmp * 15)/max);
                                          if (!tmp) tmp++;
                                          value |= tmp;
                                          *ptr++ = value;
                                       } else {
                                          if (max > 15)
                                            tmp = ((tmp * 15)/max);
                                          if (!tmp) tmp++;
                                          value = (tmp << 4);
                                       }
                                    } else {
                                       if (i & 0x01) {
                                          value &= 0xF0;
                                          *ptr++ = value;
                                       } else {
                                          value = 0;
                                       }
                                    }
                                 }
                              }
                           }

                           dsr->argus_dsrvl8.qual = type;
                           len = dsr->argus_dsrvl8.len;
                           dsrptr += len;
                        } else
                           len = 0;
                        break;
                     }

                     case ARGUS_MPLS_INDEX: {
                        struct ArgusMplsStruct *mpls  = (struct ArgusMplsStruct *) dsr;
                        struct ArgusMplsStruct *tmpls = (struct ArgusMplsStruct *) dsrptr;
                        unsigned char subtype = mpls->hdr.subtype & ~(ARGUS_MPLS_SRC_LABEL | ARGUS_MPLS_DST_LABEL);

                        *dsrptr++ = *(unsigned int *)dsr;
                        tmpls->hdr.argus_dsrvl8.len = 1;

                        if (((mpls->hdr.argus_dsrvl8.qual & 0xF0) >> 4) > 0) {
                           subtype |= ARGUS_MPLS_SRC_LABEL;
                           *dsrptr++ = mpls->slabel;
                           tmpls->hdr.argus_dsrvl8.len++;
                        }
                        if ((mpls->hdr.argus_dsrvl8.qual & 0x0F) > 0) {
                           subtype |= ARGUS_MPLS_DST_LABEL;
                           *dsrptr++ = mpls->dlabel;
                           tmpls->hdr.argus_dsrvl8.len++;
                        }
                        tmpls->hdr.subtype = subtype;
                        len = tmpls->hdr.argus_dsrvl8.len;
                        break;
                     }

                     case ARGUS_JITTER_INDEX: {
                        struct ArgusJitterStruct *jitter = (struct ArgusJitterStruct *) dsr;
                        struct ArgusJitterStruct *tjit   = (struct ArgusJitterStruct *) dsrptr;
                        int size = sizeof(jitter->src.act)/4;
                              
                        *dsrptr++ = *(unsigned int *)dsr; 
                        tjit->hdr.argus_dsrvl8.len = 1;
                                 
                        if (jitter->hdr.argus_dsrvl8.qual & ARGUS_SRC_ACTIVE_JITTER) {
                           unsigned int *tptr = (unsigned int *)&jitter->src.act;
                           for (x = 0; x < size; x++)
                              *dsrptr++ = *tptr++;
                           tjit->hdr.argus_dsrvl8.len += size;
                        }        
                        if (jitter->hdr.argus_dsrvl8.qual & ARGUS_SRC_IDLE_JITTER) {
                           unsigned int *tptr = (unsigned int *)&jitter->src.idle;
                           for (x = 0; x < size; x++)
                              *dsrptr++ = *tptr++;
                           tjit->hdr.argus_dsrvl8.len += size;
                        }     
                        if (jitter->hdr.argus_dsrvl8.qual & ARGUS_DST_ACTIVE_JITTER) {
                           unsigned int *tptr = (unsigned int *)&jitter->dst.act;
                           for (x = 0; x < size; x++)
                              *dsrptr++ = *tptr++;
                           tjit->hdr.argus_dsrvl8.len += size;
                        }     
                        if (jitter->hdr.argus_dsrvl8.qual & ARGUS_DST_IDLE_JITTER) {
                           unsigned int *tptr = (unsigned int *)&jitter->dst.idle;
                           for (x = 0; x < size; x++)
                              *dsrptr++ = *tptr++;
                           tjit->hdr.argus_dsrvl8.len += size;
                        }     
                                 
                        len = tjit->hdr.argus_dsrvl8.len;
                        break;   
                     }

                     case ARGUS_IPATTR_INDEX: {
                        struct ArgusIPAttrStruct *attr  = (struct ArgusIPAttrStruct *) dsr;
                        struct ArgusIPAttrStruct *tattr = (struct ArgusIPAttrStruct *) dsrptr;

                        *dsrptr++ = *(unsigned int *)dsr;
                        tattr->hdr.argus_dsrvl8.len = 1;

                        if (attr->hdr.argus_dsrvl8.qual & ARGUS_IPATTR_SRC) {
                           *dsrptr++ = *(unsigned int *)&attr->src;
                           tattr->hdr.argus_dsrvl8.len++;
                        }
                        if (attr->hdr.argus_dsrvl8.qual & ARGUS_IPATTR_SRC_OPTIONS) {
                           *dsrptr++ = attr->src.options;
                           tattr->hdr.argus_dsrvl8.len++;
                        }
                        if (attr->hdr.argus_dsrvl8.qual & ARGUS_IPATTR_DST) {
                           *dsrptr++ = *(unsigned int *)&attr->dst;
                           tattr->hdr.argus_dsrvl8.len++;
                        }
                        if (attr->hdr.argus_dsrvl8.qual & ARGUS_IPATTR_DST_OPTIONS) {
                           *dsrptr++ = attr->dst.options;
                           tattr->hdr.argus_dsrvl8.len++;
                        }
                        if (attr->hdr.argus_dsrvl8.qual & ARGUS_IPATTR_FRAG_INVALID) {
                           *dsrptr++ = attr->invalid_fragment;
                           tattr->hdr.argus_dsrvl8.len++;
                        }
                        len = tattr->hdr.argus_dsrvl8.len;
                        break;
                     }

                     case ARGUS_ENCAPS_INDEX: {
                        struct ArgusEncapsStruct *encaps = (struct ArgusEncapsStruct *) dsr;
                        struct ArgusDSRHeader *hdr = (struct ArgusDSRHeader *)dsrptr;
                        int x, i, slen = 0, dlen = 0;

                        if ((encaps->slen > 0) || (encaps->dlen > 0)) {
                           slen = ((encaps->slen + 3) / 4);
			   dlen = ((encaps->dlen + 3) / 4);
                        }

                        len = 3;
                        for (x = 0; x < 3; x++)
                           *dsrptr++ = ((unsigned int *)encaps)[x];       // get the standard encaps hdr and contents

                        if ((slen > 0) || (dlen > 0)) {
                           *dsrptr++ = ((unsigned int *)encaps)[x++];    // add the slen and dlen shorts
                           len++;
                           if (slen > 0) {
                              for (i = 0; i < slen; i++) {
                                 *dsrptr++ = ((unsigned int *)encaps->sbuf)[i];       // get the standard encaps len
                                 len++;
                              } 
                           } 
                           if (dlen > 0) {
                              for (i = 0; i < dlen; i++) {
                                 *dsrptr++ = ((unsigned int *)encaps->dbuf)[i];       // get the standard encaps len
                                 len++;
                              }
                           }
                        }
                        /* The same record may be serialized for several outputs. */
                        hdr->argus_dsrvl8.len = len;
                        break;
                     }

/* user capture data buffers are passed to the output
      model as (struct ArgusDataStruct *) buffers, not as
      pointers to sections of the canonical record.
      Seems wierd but is saves us a few copies        */

                     case ARGUS_SRCUSERDATA_INDEX:
                     case ARGUS_DSTUSERDATA_INDEX: {
                        unsigned short *sptr;
                        struct ArgusDataStruct *user = (struct ArgusDataStruct *) dsr;
                        len = 2 + (user->count + 3)/4;

                        sptr = (unsigned short *)&user->hdr.argus_dsrvl8;
                        *sptr = len;

                        for (x = 0; x < len; x++)
                           *dsrptr++ = ((unsigned int *)user)[x];

                        break;
                     }
                  }
                  dsrlen += len;
               }
               dsrindex &= ~ind;
            }

            retn->hdr.len = dsrlen;
            break;
         }
         case ARGUS_DATASUP:
         case ARGUS_MAR: {
            bcopy ((char *)&rec->canon, (char *) retn, rec->hdr.len * 4);
            retn->hdr = rec->hdr;
            if (state && (rec->hdr.cause & 0xf0) != ARGUS_MAR_INTERFACE)
               retn->hdr.cause = (state & 0xF0) | (retn->hdr.cause & 0x0F);
            break;
         }
      }
         
   } else {
      retn->hdr.type = ARGUS_MAR;
      retn->hdr.type  |= ARGUS_VERSION;
      retn->hdr.cause = state & 0xF0;
      retn->hdr.len = 1;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusGenerateRecord (0x%x, %d) done\n", rec, state);
#endif 
   return (retn);
}


struct ArgusRecordStruct *ArgusCopyRecordStruct (struct ArgusRecordStruct *);

struct ArgusRecordStruct *
ArgusCopyRecordStruct (struct ArgusRecordStruct *rec)
{
   struct ArgusRecordStruct *retn = NULL;
   int i;

   if (rec) {
      switch (rec->hdr.type & 0xF0) {
         case ARGUS_DATASUP:
         case ARGUS_MAR: {
            size_t bytes = rec->hdr.len * 4U;
            if (bytes <= sizeof(rec->canon) && (retn = ArgusMallocListRecord(sizeof(*retn))) != NULL) {
               memset(retn, 0, sizeof(*retn));
               retn->hdr = rec->hdr;
               memcpy(&retn->canon, &rec->canon, bytes);
            }
            break;
         }
         case ARGUS_EVENT:
         case ARGUS_NETFLOW:
         case ARGUS_FAR: {
            if ((retn = (struct ArgusRecordStruct *) ArgusMallocListRecord (sizeof(*retn))) != NULL) {
               memset(retn->dsrs, 0, sizeof(retn->dsrs));
               bcopy ((char *)&rec->hdr, (char *)&retn->hdr, sizeof (rec->hdr));
               if ((rec->hdr.type & 0xF0) == ARGUS_EVENT) {
                  /* The producer uses the event layout inside canon. Store
                   * its fixed DSRs at the normal retry-record offsets. */
                  memset(&retn->canon, 0, sizeof(retn->canon));
                  if (rec->dsrs[ARGUS_TRANSPORT_INDEX])
                     memcpy(&retn->canon.trans, rec->dsrs[ARGUS_TRANSPORT_INDEX], sizeof(retn->canon.trans));
                  if (rec->dsrs[ARGUS_TIME_INDEX])
                     memcpy(&retn->canon.time, rec->dsrs[ARGUS_TIME_INDEX], sizeof(retn->canon.time));
               } else
                  memcpy(&retn->canon, &rec->canon, sizeof(retn->canon));

               retn->status    = rec->status;
               retn->trans     = rec->trans;
               retn->timeout   = rec->timeout;

               if ((retn->dsrindex = rec->dsrindex)) {
                  for (i = 0; i < ARGUSMAXDSRTYPE; i++) {
                     if (rec->dsrs[i] != NULL) {
                        switch (i) {
                           case ARGUS_TRANSPORT_INDEX: retn->dsrs[i] = &retn->canon.trans.hdr; break;
                           case ARGUS_TIME_INDEX:      retn->dsrs[i] = &retn->canon.time.hdr; break;
                           case ARGUS_FLOW_INDEX:      retn->dsrs[i] = &retn->canon.flow.hdr; break;
                           case ARGUS_FLOW_HASH_INDEX: retn->dsrs[i] = &retn->canon.hash.hdr; break;
                           case ARGUS_METRIC_INDEX:    retn->dsrs[i] = &retn->canon.metric.hdr; break;
                           case ARGUS_NETWORK_INDEX:   retn->dsrs[i] = &retn->canon.net.hdr; break;
                           case ARGUS_ASN_INDEX:       retn->dsrs[i] = &retn->canon.asn.hdr; break;
                           case ARGUS_IPATTR_INDEX:    retn->dsrs[i] = &retn->canon.attr.hdr; break;
                           case ARGUS_JITTER_INDEX:    retn->dsrs[i] = &retn->canon.jitter.hdr; break;
                           case ARGUS_ICMP_INDEX:      retn->dsrs[i] = &retn->canon.icmp.hdr; break;
                            case ARGUS_ENCAPS_INDEX: {
                               /*
                                * rec->canon (bcopy()'d into retn->canon just
                                * above, at the top of this ARGUS_FAR case)
                                * includes struct ArgusEncapsStruct's sbuf/
                                * dbuf raw heap pointers by value -- a
                                * shallow copy. Left as-is, rec->canon.encaps
                                * and retn->canon.encaps would share the same
                                * sbuf/dbuf allocations, and both rec and
                                * retn are independent ArgusRecordStruct
                                * list records that each get released via
                                * ArgusFreeListRecord() (which frees
                                * dsrs[ARGUS_ENCAPS_INDEX]'s sbuf/dbuf) --
                                * leading to a double-free/use-after-free
                                * once either one is freed.
                                *
                                * Fixed the same way ARGUS_SRCUSERDATA_INDEX/
                                * ARGUS_DSTUSERDATA_INDEX (immediately above)
                                * already handle the identical shared-heap-
                                * buffer problem: give retn its own,
                                * independently-allocated copy of sbuf/dbuf,
                                * rather than sharing rec's.
                                */
                               struct ArgusEncapsStruct *rencaps = &retn->canon.encaps;
                               retn->dsrs[i] = &rencaps->hdr;
                               rencaps->sbuf = NULL;
                               rencaps->dbuf = NULL;

                               if (rencaps->slen > 0) {
                                  if ((rencaps->sbuf = (char *) ArgusCalloc(1, ((rencaps->slen + 3) / 4) * 4)) != NULL) {
                                     bcopy (((struct ArgusEncapsStruct *)rec->dsrs[i])->sbuf, rencaps->sbuf, rencaps->slen);
                                  } else
                                     goto copy_failed;
                               }
                               if (rencaps->dlen > 0) {
                                  if ((rencaps->dbuf = (char *) ArgusCalloc(1, ((rencaps->dlen + 3) / 4) * 4)) != NULL) {
                                     bcopy (((struct ArgusEncapsStruct *)rec->dsrs[i])->dbuf, rencaps->dbuf, rencaps->dlen);
                                  } else
                                     goto copy_failed;
                               }
                               break;
                            }
                           case ARGUS_PSIZE_INDEX:     retn->dsrs[i] = &retn->canon.psize.hdr; break;
                           case ARGUS_MAC_INDEX:       retn->dsrs[i] = &retn->canon.mac.hdr; break;
                           case ARGUS_VLAN_INDEX:      retn->dsrs[i] = &retn->canon.vlan.hdr; break;
                           case ARGUS_GENEVE_INDEX:    retn->dsrs[i] = &retn->canon.gen.hdr; break;
                           case ARGUS_CONTEXT_INDEX:   retn->dsrs[i] = &retn->canon.context.hdr; break;
                           case ARGUS_LOCAL_INDEX:
                              retn->local = rec->local;
                              retn->dsrs[i] = &retn->local.hdr;
                              break;
                           case ARGUS_GRE_INDEX:       retn->dsrs[i] = &retn->canon.gre.hdr; break;
                           case ARGUS_VXLAN_INDEX:     retn->dsrs[i] = &retn->canon.vxlan.hdr; break;
                           case ARGUS_MPLS_INDEX:      retn->dsrs[i] = &retn->canon.mpls.hdr; break;
                           case ARGUS_BEHAVIOR_INDEX:  retn->dsrs[i] = &retn->canon.actor.hdr; break;

                           case ARGUS_SRCUSERDATA_INDEX:
                           case ARGUS_DSTUSERDATA_INDEX: {
                              struct ArgusDataStruct *user = (struct ArgusDataStruct *) rec->dsrs[i];
                              /* A blocked client outlives the producer's
                               * record. count is the stored length; size may
                               * describe uncompressed data. Pad to v5 words. */
                              int words = 2 + (user->count + 3) / 4;
                              retn->dsrs[i] = ArgusCalloc(words, 4);
                              if (!retn->dsrs[i])
                                 goto copy_failed;
                              memcpy(retn->dsrs[i], user, sizeof(*user) + user->count);
                              break;
                           }
                        }

                     } else {
                        retn->dsrindex &= ~(0x01 << i);
                     }
                  }
               }

               retn->srate     = rec->srate;
               retn->drate     = rec->drate;
               retn->sload     = rec->sload;
               retn->dload     = rec->dload;
               retn->dur       = rec->dur;
               retn->pcr       = rec->pcr;
               retn->sploss    = rec->sploss;
               retn->dploss    = rec->dploss;
            }
            break;
         }
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusCopyRecordStruct (0x%x) done\n", rec);
#endif 
   return (retn);
copy_failed:
   ArgusFreeListRecord(retn);
   return NULL;
}


struct ArgusRecordStruct *
ArgusGenerateListRecord (struct ArgusModelerStruct *model, struct ArgusFlowStruct *flow, unsigned char state)
{
   struct ArgusRecordStruct *retn = NULL;
   int dsrlen = 1, i;

   if ((retn = (struct ArgusRecordStruct *) ArgusMallocListRecord (sizeof(*retn))) != NULL) {
      if (flow) {
         bcopy ((char *)&flow->canon, (char *)&retn->canon, sizeof (flow->canon));
         if ((retn->dsrindex = flow->dsrindex) != 0) {
            for (i = 0; i < ARGUSMAXDSRTYPE; i++) {
               if (flow->dsrs[i] != NULL) {
                  switch (i) {
                     case ARGUS_CONTEXT_INDEX:     retn->dsrs[i] = &retn->canon.context.hdr; break;
                     case ARGUS_TRANSPORT_INDEX:   retn->dsrs[i] = &retn->canon.trans.hdr; break;
                     case ARGUS_TIME_INDEX:        retn->dsrs[i] = &retn->canon.time.hdr; break;
                     case ARGUS_ENCAPS_INDEX: {
                        /*
                         * flow->canon (bcopy()'d into retn->canon just above)
                         * includes struct ArgusEncapsStruct's sbuf/dbuf raw
                         * pointers by value -- a shallow copy. Left as-is,
                         * both flow->canon.encaps and retn->canon.encaps end
                         * up holding the exact same sbuf/dbuf pointers, with
                         * two independent, unsynchronized owners and
                         * lifetimes: retn is handed to the (separate,
                         * concurrently-running) output thread for
                         * asynchronous transmission via ArgusGenerateRecord()
                         * (which reads sbuf/dbuf back out), while flow
                         * continues on to ArgusDeleteObject() (called from
                         * the modeler/capture thread, typically very soon
                         * after, once the flow's timeout/close processing
                         * finishes), which unconditionally ArgusFree()s
                         * encaps->sbuf/dbuf. Whichever of those two threads
                         * loses the race gets a use-after-free.
                         *
                         * Fixed the same way ARGUS_SRCUSERDATA_INDEX/
                         * ARGUS_DSTUSERDATA_INDEX (immediately below) already
                         * handle the identical shared-heap-buffer-ownership
                         * problem for their own buffers: transfer ownership
                         * of sbuf/dbuf to the list record being generated
                         * (retn) and null out flow's copies, so
                         * ArgusDeleteObject()'s free of flow->canon.encaps.*
                         * becomes a no-op and retn is left as the buffers'
                         * sole owner. ArgusFreeListRecord() (common/argus_util.c)
                         * is extended alongside this fix to free
                         * retn->canon.encaps.sbuf/dbuf when the list record
                         * itself is finally released, mirroring exactly how
                         * it already frees SRCUSERDATA/DSTUSERDATA today.
                         */
                        retn->dsrs[i] = &retn->canon.encaps.hdr;
                        flow->canon.encaps.sbuf = NULL;
                        flow->canon.encaps.dbuf = NULL;
                        break;
                     }
                     case ARGUS_FLOW_INDEX:        retn->dsrs[i] = &retn->canon.flow.hdr; break;
                     case ARGUS_FLOW_HASH_INDEX:   retn->dsrs[i] = &retn->canon.hash.hdr; break;
                     case ARGUS_METRIC_INDEX:      retn->dsrs[i] = &retn->canon.metric.hdr; break;
                     case ARGUS_ASN_INDEX:         retn->dsrs[i] = &retn->canon.asn.hdr; break;
                     case ARGUS_PSIZE_INDEX:       retn->dsrs[i] = &retn->canon.psize.hdr; break;
                     case ARGUS_IPATTR_INDEX:      retn->dsrs[i] = &retn->canon.attr.hdr; break;
                     case ARGUS_MAC_INDEX: {
                        struct ArgusMacStruct *mac = &retn->canon.mac;

                        /* A malformed suffix alone is not evidence of PRP traffic. */
                        if (mac->hdr.subtype == ARGUS_MAC_DSR_V2 &&
                            !mac->src_prp.lan_a.packets && !mac->src_prp.lan_b.packets &&
                            !mac->dst_prp.lan_a.packets && !mac->dst_prp.lan_b.packets) {
                           mac->hdr.subtype = ARGUS_MAC_DSR_BASE;
                           mac->hdr.argus_dsrvl8.len = ARGUS_MAC_DSR_BASE_LEN;
                           mac->hdr.argus_dsrvl8.qual &= ~(ARGUS_MAC_SRC_PRP | ARGUS_MAC_DST_PRP);
                        }
                        retn->dsrs[i] = &mac->hdr;
                        break;
                     }
                     case ARGUS_ICMP_INDEX:        retn->dsrs[i] = &retn->canon.icmp.hdr; break;

/* pass the user data buffer into the list record */
                     case ARGUS_SRCUSERDATA_INDEX:
                     case ARGUS_DSTUSERDATA_INDEX: {
                        struct ArgusDataStruct *data = (struct ArgusDataStruct *) retn->dsrs[i];
                        retn->dsrs[i] = flow->dsrs[i];
                        flow->dsrs[i] = NULL;
                        if (data != NULL) {
                           ArgusFree(data);
                        }
                        break;
                     }

                     case ARGUS_NETWORK_INDEX: {
                        switch (retn->canon.net.hdr.subtype & 0x7F) {
                           case ARGUS_NETWORK_SUBTYPE_FRAG:
                              retn->canon.net.net_union.frag.parent = NULL;
                              retn->canon.net.net_union.frag.offsets.nxt = NULL;
                              retn->dsrs[i] = &retn->canon.net.hdr;
                              break;
                           case ARGUS_TCP_STATUS:
                           case ARGUS_TCP_PERF:
                              ArgusTCPFlowRecord (&retn->canon.net, state);
                              retn->dsrs[i] = &retn->canon.net.hdr;
                              break;

                           case ARGUS_ESP_DSR:
                              ArgusESPFlowRecord (&retn->canon.net, state);
                              retn->dsrs[i] = &retn->canon.net.hdr;
                              break;

                           default:
                              retn->dsrs[i] = &retn->canon.net.hdr;
                              break;
                        }
                        break;
                     }

                     case ARGUS_MPLS_INDEX:        retn->dsrs[i] = &retn->canon.mpls.hdr; break;
                     case ARGUS_VLAN_INDEX:        retn->dsrs[i] = &retn->canon.vlan.hdr; break;
                     case ARGUS_VXLAN_INDEX:       retn->dsrs[i] = &retn->canon.vxlan.hdr; break;
                     case ARGUS_GENEVE_INDEX:      retn->dsrs[i] = &retn->canon.gen.hdr; break;
                     case ARGUS_GRE_INDEX:         retn->dsrs[i] = &retn->canon.gre.hdr; break;

                     case ARGUS_JITTER_INDEX: {
                        struct ArgusJitterStruct *jitter  = &retn->canon.jitter;

                        if ((flow->stime.act.n || flow->dtime.act.n) ||(flow->stime.idle.n || flow->dtime.idle.n)) {
                           
                           jitter->hdr.argus_dsrvl8.qual = 0;
                           jitter->hdr.argus_dsrvl8.len  = 1;

                           if (flow->stime.act.n) {
                              struct ArgusStatsObject *tjit = (struct ArgusStatsObject *) (&jitter->src.act);
                              tjit->n       = flow->stime.act.n;
                              tjit->minval  = flow->stime.act.minval;
                              tjit->maxval  = flow->stime.act.maxval;
                              tjit->meanval = (float)flow->stime.act.sum / flow->stime.act.n;
                              tjit->stdev   = sqrtf (((float)flow->stime.act.sumsqrd/flow->stime.act.n) -
                                                pow (((float)flow->stime.act.sum)/flow->stime.act.n, 2.0));
                              
                              jitter->hdr.argus_dsrvl8.qual |= ARGUS_SRC_ACTIVE_JITTER;
                              jitter->hdr.argus_dsrvl8.len  += sizeof(*tjit)/4;
                              tjit++;
                           }

                           if (flow->stime.idle.n) {
                              struct ArgusStatsObject *tjit = (struct ArgusStatsObject *) (&jitter->src.idle);
                              tjit->n       = flow->stime.idle.n;
                              tjit->minval  = flow->stime.idle.minval;
                              tjit->maxval  = flow->stime.idle.maxval;
                              tjit->meanval = (float)flow->stime.idle.sum / flow->stime.idle.n;
                              tjit->stdev   = (float)sqrtf ((flow->stime.idle.sumsqrd/flow->stime.idle.n) -
                                                      pow ((flow->stime.idle.sum)/flow->stime.idle.n, 2.0));

                              jitter->hdr.argus_dsrvl8.qual |= ARGUS_SRC_IDLE_JITTER;
                              jitter->hdr.argus_dsrvl8.len  += sizeof(*tjit)/4;
                              tjit++;
                           }

                           if (flow->dtime.act.n) {
                              struct ArgusStatsObject *tjit = (struct ArgusStatsObject *) (&jitter->dst.act);
                              tjit->n       = flow->dtime.act.n;
                              tjit->minval  = flow->dtime.act.minval;
                              tjit->maxval  = flow->dtime.act.maxval;
                              tjit->meanval = (float)flow->dtime.act.sum / flow->dtime.act.n;
                              tjit->stdev   = (float)sqrtf (((float)flow->dtime.act.sumsqrd/flow->dtime.act.n) -
                                                      pow (((float)flow->dtime.act.sum)/flow->dtime.act.n, 2.0));

                              jitter->hdr.argus_dsrvl8.qual |= ARGUS_DST_ACTIVE_JITTER;
                              jitter->hdr.argus_dsrvl8.len  += sizeof(*tjit)/4;
                              tjit++;
                           }

                           if (flow->dtime.idle.n) {
                              struct ArgusStatsObject *tjit = (struct ArgusStatsObject *) (&jitter->dst.idle);
                              tjit->n       = flow->dtime.act.n;
                              tjit->n       = flow->dtime.idle.n;
                              tjit->minval  = flow->dtime.idle.minval;
                              tjit->maxval  = flow->dtime.idle.maxval;
                              tjit->meanval = (float)flow->dtime.idle.sum/flow->dtime.idle.n;
                              tjit->stdev   = (float)(sqrtf (((float)flow->dtime.idle.sumsqrd/flow->dtime.idle.n) -
                                                      pow (((float)flow->dtime.idle.sum)/flow->dtime.idle.n, 2.0)));

                              jitter->hdr.argus_dsrvl8.qual |= ARGUS_DST_IDLE_JITTER;
                              jitter->hdr.argus_dsrvl8.len  += sizeof(*tjit)/4;
                              tjit++;
                           }
             
                           retn->dsrindex |= ARGUS_JITTER_INDEX;
                           retn->dsrs[i] = (struct ArgusDSRHeader *)jitter;

                        } else {
                           retn->dsrindex &= ~ARGUS_JITTER_INDEX;
                           retn->dsrs[i] = NULL;
                        }

                        break;
                     }

                     case ARGUS_BEHAVIOR_INDEX: {
                        struct ArgusBehaviorStruct *actor = &retn->canon.actor;
                        retn->dsrs[i] = NULL;
                        int value;

                        if ((value = getArgusKeystroke(model)) > 0) {
                           actor->hdr.type    = ARGUS_BEHAVIOR_DSR;
                           actor->hdr.subtype = 0;
                           actor->hdr.argus_dsrvl8.len = sizeof(*actor)/4;
                           actor->keyStroke.src.n_strokes = flow->skey.n_strokes;
                           actor->keyStroke.dst.n_strokes = 0;

                           if (flow->skey.n_pkts >= model->ArgusKeyStroke.n_min) {
                              if ((value == ARGUS_SSH_KEYSTROKE) && (flow->status & ARGUS_SSH_MONITOR)) {
                                 actor->hdr.subtype = ARGUS_SSH_KEYSTROKE;
                                 retn->dsrs[i] = (struct ArgusDSRHeader *)actor;
                              } else
                              if (value == ARGUS_TCP_KEYSTROKE) {
                                 actor->hdr.subtype = ARGUS_TCP_KEYSTROKE;
                                 retn->dsrs[i] = (struct ArgusDSRHeader *)actor;
                              }
                           }

                        }
                        if (retn->dsrs[i] == NULL) {
                           actor->keyStroke.src.n_strokes = 0;
                           actor->keyStroke.dst.n_strokes = 0;
                           retn->dsrindex &= ~ARGUS_BEHAVIOR_INDEX;
                        }
                        break;
                     }
                  }

                  if (retn->dsrs[i]) {
                     dsrlen += ((retn->dsrs[i]->type & 0x80) ? 1 : 
                               ((retn->dsrs[i]->type == ARGUS_DATA_DSR) ? retn->dsrs[i]->argus_dsrvl16.len :
                                                                           retn->dsrs[i]->argus_dsrvl8.len  ));
                  }

               } else {
                  switch (i) {
                     case ARGUS_SRCUSERDATA_INDEX:
                     case ARGUS_DSTUSERDATA_INDEX:
                        if (retn->dsrs[i] != NULL)
                           ArgusFree(retn->dsrs[i]);
                  }

                  retn->dsrs[i] = NULL;
                  retn->dsrindex &= ~(0x01 << i);
               }
            }

         } else {
            if (retn->dsrs[ARGUS_SRCUSERDATA_INDEX] != NULL) {
               ArgusFree(retn->dsrs[ARGUS_SRCUSERDATA_INDEX]);
               retn->dsrs[ARGUS_SRCUSERDATA_INDEX] = NULL;
               retn->dsrindex &= ~(0x01 << ARGUS_SRCUSERDATA_INDEX);
            }
            if (retn->dsrs[ARGUS_DSTUSERDATA_INDEX] != NULL) {
               ArgusFree(retn->dsrs[ARGUS_DSTUSERDATA_INDEX]);
               retn->dsrs[ARGUS_DSTUSERDATA_INDEX] = NULL;
               retn->dsrindex &= ~(0x01 << ARGUS_DSTUSERDATA_INDEX);
            }
         }

         retn->srate     = ArgusFetchSrcRate(retn);
         retn->drate     = ArgusFetchDstRate(retn);
         retn->sload     = ArgusFetchSrcLoad(retn);
         retn->dload     = ArgusFetchDstRate(retn);
         retn->dur       = ArgusFetchDuration(retn);
         retn->pcr       = ArgusFetchAppByteRatio(retn);
         retn->sploss    = ArgusFetchPercentSrcLoss(retn);
         retn->dploss    = ArgusFetchPercentDstLoss(retn);

         if (model->ArgusSrc && model->ArgusSrc->ArgusGenerateLocality && (retn->dsrindex & (1U << ARGUS_FLOW_INDEX)))
            dsrlen += ArgusRecordLocality(model->ArgusSrc, flow, retn);

      } else {
         retn->dsrindex = 0;
         bzero ((char *)&retn->canon, sizeof(retn->canon));
         bzero ((char *)&retn->dsrs, sizeof(retn->dsrs));
      }

      if (!(flow) && ((state == ARGUS_STOP) || (state == ARGUS_ERROR))) {
         retn->hdr.type = ARGUS_MAR;
         retn->status    = 0;
         retn->trans     = 0;
         retn->timeout   = 0;

      } else {
         retn->hdr.type  = flow->canon.hdr.type | ARGUS_FAR;
         retn->status    = flow->status;
         retn->trans     = flow->trans;
         retn->timeout   = flow->timeout;
      }

      retn->hdr.type  |= ARGUS_VERSION;
      retn->hdr.cause = state & 0xF0;
      retn->hdr.len = dsrlen;

   } else {
#ifdef ARGUSDEBUG
      ArgusDebug (3, "ArgusMallocListRecord (%d) returned NULL\n", sizeof(*retn)); 
#endif 
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusGenerateListRecord (%p, %p, %d) returning %p\n", model, flow, state, retn);
#endif 
   return (retn);
}


void
ArgusSendFlowRecord (struct ArgusModelerStruct *model, struct ArgusFlowStruct *flow, unsigned char state)
{
   struct ArgusRecordStruct *argus;
#ifdef ARGUSDEBUG
   int scheduled = 0;
#endif

   if (flow != NULL) {
      if (model->ArgusOutputList) {
         struct ArgusFlowStruct *frag;
         if ((frag = (struct ArgusFlowStruct *)flow->frag.start) != NULL) {
            do {
               ArgusUpdateParentFlow(model, frag);
               frag = (struct ArgusFlowStruct *)frag->qhdr.nxt;
            } while (frag != (struct ArgusFlowStruct *)flow->frag.start);
         }

         if (flow->canon.metric.src.pkts || flow->canon.metric.dst.pkts) {
            if ((flow->canon.trans.seqnum = model->ArgusSeqNum++) == 0xFFFFFFFF)
               flow->canon.trans.seqnum = model->ArgusSeqNum++;

            if ((argus = ArgusGenerateListRecord (model, flow, state)) != NULL) {
               ArgusQueueOutput(model->ArgusOutputList, argus);
               flow->status |= ARGUS_RECORD_WRITTEN;
               model->ArgusTotalSends++;
#ifdef ARGUSDEBUG
               scheduled = 1;
#endif
            }

#ifdef ARGUSDEBUG
            if (scheduled)
               ArgusDebug (9, "ArgusSendFlowRecord (%p, %p, %d) scheduled %p\n", model, flow, state, argus);
            else
               ArgusDebug (9, "ArgusSendFlowRecord (%p, %p, %d) done\n", model, flow, state);
#endif 
         } else {
            model->ArgusTotalBadSends++;
         }

      } else {
#ifdef ARGUSDEBUG
         ArgusDebug (3, "ArgusSendFlowRecord (%p, %p, %d) no model->ArgusOutputList\n", model, flow, state);
#endif 
      }

   } else {
#ifdef ARGUSDEBUG
      ArgusDebug (2, "ArgusSendFlowRecord (%p, %p, %d) no flow provided\n", model, flow, state);
#endif 
   }
}


void
ArgusModelerCleanUp (struct ArgusModelerStruct *model)
{
   struct ArgusQueueStruct *queue;

   if ((model->ArgusTimeOutQueues != NULL) && (model->ArgusTimeOutQueues->count > 0)) {
      int i, cnt = model->ArgusTimeOutQueues->count;

      for (i = 0; i < cnt; i++) {
         queue = (struct ArgusQueueStruct *)ArgusPopQueue (model->ArgusTimeOutQueues, ARGUS_LOCK);
         if (queue->count) {
#ifdef ARGUSDEBUG
            ArgusDebug (9, "ArgusModelerCleanUp(%p) ArgusProcessQueue(%p) timeout queue with %d records\n", model, queue, queue->count);
#endif 
            ArgusProcessQueue (model, queue, ARGUS_SHUTDOWN);
         }
         ArgusDeleteQueue (queue);
      }
      ArgusDeleteQueue (model->ArgusTimeOutQueues);
      model->ArgusTimeOutQueues = NULL;
   }

   if (model->ArgusStatusQueue) {
      queue = model->ArgusStatusQueue;

#ifdef ARGUSDEBUG
      ArgusDebug (8, "ArgusModelerCleanUp(%p) ArgusProcessQueue(%p) status queue with %d records %d sent\n", model, queue, queue->count, model->ArgusTotalSends);
#endif 

      if (queue->count)
         ArgusProcessQueue (model, queue, ARGUS_SHUTDOWN);

      ArgusDeleteQueue (queue);
      model->ArgusStatusQueue = NULL;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (3, "ArgusModelerCleanUp (%p) returning\n", model);
#endif 
}

int ArgusCmp(void *, void *, int);

int
ArgusCmp(void *p1, void *p2, int len)
{
   unsigned int *c1 = p1, *c2 = p2;
   int retn = 0, i = 0;

   for (; i < len; i++, c1++, c2++)
      if (*c1 != *c2)
         break;

   if (i != len)
      retn = c1[i] - c2[i];

   return(retn);
}


/* A zero ip6_plen carries data only when the first Hop-by-Hop header has
 * a valid RFC 2675 Jumbo Payload option. Never substitute the capture size. */
static uint32_t
ArgusIPv6JumboLength(const unsigned char *hop, int available)
{
   int pos = 2, end;
   if (available < 2 || (end = (hop[1] + 1) * 8) > available)
      return 0;
   while (pos < end) {
      unsigned int type = hop[pos++];
      if (type == 0) /* Pad1 */
         continue;
      if (pos == end)
         return 0;
      int size = hop[pos++];
      if (size > end - pos)
         return 0;
      if (type == 0xc2) {
         if (size != 4)
            return 0;
         uint32_t jumbo = EXTRACT_32BITS(hop + pos);
         return jumbo > UINT16_MAX ? jumbo : 0;
      }
      pos += size;
   }
   return 0;
}

void *
ArgusCreateIPv6Flow (struct ArgusModelerStruct *model, struct ip6_hdr *ip)
{
   void *retn = NULL;
   struct ArgusSystemFlow *tflow;

   int captured = ArgusAvailableBytes(model, (unsigned char *)ip);
   if (captured >= (int)sizeof(*ip)) {
      int nxt = ip->ip6_nxt, i = 0;
      int wire;
      uint32_t payload = ntohs(ip->ip6_plen);
      unsigned char *cursor = (unsigned char *)(ip + 1);
      struct ip6_frag *frag = NULL;
      int has_ah = 0;
      unsigned int saddr[4], *sp = saddr;
      unsigned int daddr[4], *dp = daddr;
      unsigned short alen, sport = 0, dport = 0;
      unsigned int *rsp, *rdp;

      tflow = model->ArgusThisFlow;

      bcopy(&ip->ip6_src, sp, sizeof(ip->ip6_src));
      bcopy(&ip->ip6_dst, dp, sizeof(ip->ip6_dst));

      wire = model->ArgusThisLength - sizeof(*ip);
      captured -= sizeof(*ip);
      if (payload == 0 && nxt == IPPROTO_HOPOPTS)
         payload = ArgusIPv6JumboLength(cursor, captured);
      if ((uint32_t)wire > payload)
         wire = payload;
      if (captured > wire)
         captured = wire;

      while (nxt == IPPROTO_FRAGMENT || nxt == IPPROTO_HOPOPTS ||
             nxt == IPPROTO_DSTOPTS || nxt == IPPROTO_ROUTING || nxt == IPPROTO_AH) {
         int size;
         if (captured < 2)
            return NULL;
         if (nxt == IPPROTO_FRAGMENT) {
            size = sizeof(*frag);
            frag = (struct ip6_frag *)cursor;
         } else if (nxt == IPPROTO_AH) {
            size = (cursor[1] + 2) * 4;
            if (size < 12)
               return NULL;
            has_ah = 1;
         } else {
            size = (cursor[1] + 1) * 8;
         }
          if (size > captured)
             return NULL;
         if (nxt == IPPROTO_FRAGMENT)
            model->ArgusThisFragmentLength = wire - size;
         nxt = cursor[0];
         /* The transport protocol may follow one or more extension headers. */
         ArgusMatchIPv6NextHeader(model, nxt);
         cursor += size;
         wire -= size;
         captured -= size;
         if (frag && (frag->ip6f_offlg & IP6F_OFF_MASK))
            break;
      }
      if ((model->ArgusFlowKey & ARGUS_FLOW_KEY_CLASSIC5TUPLE) &&
          !(frag && (frag->ip6f_offlg & IP6F_OFF_MASK)) &&
          (nxt == IPPROTO_TCP || nxt == IPPROTO_UDP) && captured < 4)
         return NULL;

      model->ArgusThisIpHdr = ip;
      model->ArgusThisIpv6Frag = frag;
      model->ArgusThisUpHdr = cursor;
      model->ArgusThisLength = wire;
      model->ArgusSnapLength = captured;
      model->ArgusThisSnapEnd = cursor + captured;
      if (has_ah)
         model->ArgusThisEncaps |= ARGUS_ENCAPS_AH;

      tflow->hdr.type       = ARGUS_FLOW_DSR;
      retn = tflow;
      if (model->ArgusFlowKey & ARGUS_FLOW_KEY_CLASSIC5TUPLE) {
         tflow->hdr.subtype           = ARGUS_FLOW_CLASSIC5TUPLE;
         tflow->hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV6;
         tflow->hdr.argus_dsrvl8.len  = 11;
         tflow->ipv6_flow.ip_p        = nxt;
         tflow->ipv6_flow.flow        = 0;

         if (frag && (frag->ip6f_offlg & IP6F_OFF_MASK)) {
            return ArgusCreateFRAGFlow(model, ip, ETHERTYPE_IPV6);
         } else {
            switch (nxt) {
               case IPPROTO_TCP: {
                  struct tcphdr *tp = (struct tcphdr *) model->ArgusThisUpHdr;
                  /* unlike the equivalent IPv4 path (ArgusTcp.c:82, STRUCTCAPTURED(model,
                   * *thdr)), this IPv6 path had no check that the TCP header is actually
                   * captured before reading th_sport/th_dport. */
                  if (BYTESCAPTURED(model, *tp, 4)) {
                     sport = ntohs(tp->th_sport);
                     dport = ntohs(tp->th_dport);
                  }
                  break;
               }

               case IPPROTO_UDP: {
                  struct udphdr *up = (struct udphdr *) model->ArgusThisUpHdr;
                  if (BYTESCAPTURED(model, *up, 4)) {
                     sport = ntohs(up->uh_sport);
                     dport = ntohs(up->uh_dport);
                  }
                  /* confirm the 2 padding bytes immediately after the UDP header are
                   * within the captured snapshot before reading them (see IPv4 equivalent
                   * fix above). */
                  if (((sport == 53) || (dport == 53)) &&
                      BYTESCAPTURED(model, *up, sizeof(struct udphdr) + 2)) {
                     unsigned short pad = ntohs(*(u_int16_t *)(up + 1));
                     bcopy(&pad, &model->ArgusThisFlow->ipv6_flow.smask, 2);
                  }
                  break;
               }

               case IPPROTO_ESP: {
                  retn = ArgusCreateESPv6Flow(model, ip);
                  return (retn);
                  break;
               }

               case IPPROTO_ICMPV6: {
                  retn = ArgusCreateICMPv6Flow(model, (struct icmp6_hdr *)model->ArgusThisUpHdr);
                  return (retn);
                  break;
               }
              
               case IPPROTO_IGMP: {
                  retn = ArgusCreateIGMPv6Flow(model, (struct igmp *)model->ArgusThisUpHdr);
                  return (retn);
                  break;
               }

               default:
                  break;
            }
         }

         if (model->ArgusFlowType == ARGUS_BIDIRECTIONAL) {
            rsp = (unsigned int *)&tflow->ipv6_flow.ip_src;
            rdp = (unsigned int *)&tflow->ipv6_flow.ip_dst;
            alen = sizeof(ip->ip6_src)/sizeof(int);

            while ((i < alen) && (*dp == *sp)) {   /* copy while they are equal */
               *rsp++ = *sp++;                     /* leave pointers where they are not */
               *rdp++ = *dp++;
               i++;
            }
            if (i < alen) {
               if (ntohl(*sp) > ntohl(*dp)) {
                  unsigned int *tmp = rdp;
                  rdp = rsp;
                  rsp = tmp;
                  model->state |= ARGUS_DIRECTION;
               }
               while (i < alen) {
                  *rsp++ = *sp++;
                  *rdp++ = *dp++;
                  i++;
               }
            } else {
               if (sport < dport)
                  model->state |= ARGUS_DIRECTION;
            }
      
            if (model->state & ARGUS_DIRECTION) {
               tflow->hdr.subtype       |= ARGUS_REVERSE;
               tflow->ipv6_flow.sport    = dport;
               tflow->ipv6_flow.dport    = sport;
            } else {
               tflow->ipv6_flow.sport    = sport;
               tflow->ipv6_flow.dport    = dport;
            }
         } else {
            memcpy(tflow->ipv6_flow.ip_src, saddr, sizeof(saddr));
            memcpy(tflow->ipv6_flow.ip_dst, daddr, sizeof(daddr));
            tflow->ipv6_flow.sport = sport;
            tflow->ipv6_flow.dport = dport;
         }

      } else if (model->ArgusFlowKey & ARGUS_FLOW_KEY_LAYER_3_MATRIX) {
         tflow->hdr.subtype           = ARGUS_FLOW_LAYER_3_MATRIX;
         tflow->hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV6;
         tflow->hdr.argus_dsrvl8.len  = 9;

         /* A matrix key contains only the two network-order addresses. */
         if (model->ArgusFlowType == ARGUS_BIDIRECTIONAL && memcmp(saddr, daddr, sizeof(saddr)) > 0) {
            sp = daddr;
            dp = saddr;
            model->state |= ARGUS_DIRECTION;
            tflow->hdr.subtype |= ARGUS_REVERSE;
         }
         memcpy(tflow->ipv6_flow.ip_src, sp, sizeof(saddr));
         memcpy(tflow->ipv6_flow.ip_dst, dp, sizeof(daddr));
         tflow->ipv6_flow.sport = 0;
         tflow->ipv6_flow.dport = 0;
         tflow->ipv6_flow.ip_p = 0;
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (9, "ArgusCreateIPv6Flow (0x%x, 0x%x) returning %d\n", model, ip, retn);
#endif 

   return (retn);
}

void *
ArgusCreateIPv4Flow (struct ArgusModelerStruct *model, struct ip *ip)
{
   void *retn = model->ArgusThisFlow;
   unsigned char *nxtHdr;
   struct ip tipbuf, *tip = &tipbuf;
   arg_uint16 sport = 0, dport = 0;
   arg_uint8  proto, tp_p = 0;
   arg_uint32 len;
   int hlen, ArgusOptionLen;

   if ((ip != NULL) && STRUCTCAPTURED(model, *ip)) {
      /* F-16 fix: ip->ip_hl must not be read until after the NULL/STRUCTCAPTURED
       * check above -- previously nxtHdr was computed from ip->ip_hl before this
       * point, dereferencing ip unconditionally. */
      model->ArgusThisIpHdr = ip;
 
#ifdef _LITTLE_ENDIAN
      bzero(tip, sizeof(*tip));
      tip->ip_len = ntohs(ip->ip_len);
      tip->ip_id  = ntohs(ip->ip_id);
      tip->ip_v   = ip->ip_v;
      tip->ip_hl  = ip->ip_hl;
      tip->ip_off = ntohs(ip->ip_off);
      tip->ip_src.s_addr =  ntohl(ip->ip_src.s_addr);
      tip->ip_dst.s_addr =  ntohl(ip->ip_dst.s_addr);
#else
      tip = ip;
#endif 
   
      hlen = tip->ip_hl << 2;
      int fragmented = tip->ip_off & (IP_MF | 0x1fff);
      int fragment_key = tip->ip_off & 0x1fff;
      if (fragmented) {
         int captured = ArgusAvailableBytes(model, (unsigned char *)ip);
         len = ArgusIPv4FragmentLength(ip, model->ArgusThisLength);
          model->ArgusThisFragmentLength = len;
         if (!len || hlen > captured || ((ip->ip_p == IPPROTO_UDP || ip->ip_p == IPPROTO_TCP) &&
                                         (captured - hlen < 4 || len < 4)))
            fragment_key = 1; /* No usable transport key; account by IPv4 ID. */
         nxtHdr = (unsigned char *)ip + (hlen <= captured ? hlen : captured);
         model->ArgusSnapLength = hlen <= captured ? captured - hlen : 0;
         if (model->ArgusSnapLength > (int)len)
            model->ArgusSnapLength = len;
         model->ArgusThisUpHdr = nxtHdr;
         model->ArgusThisSnapEnd = nxtHdr + model->ArgusSnapLength;
      } else {
         len = tip->ip_len - hlen;
         nxtHdr = (unsigned char *)ip + hlen;
         model->ArgusSnapLength -= hlen;
      }

      model->ArgusOptionIndicator = '\0';
      if ((ArgusOptionLen = (hlen - sizeof (struct ip))) > 0) {
         /* hlen (and thus ArgusOptionLen) is derived from the attacker-controlled
          * ip_hl field (0-15, up to 60 bytes total header) -- confirm the options
          * region is actually captured before parsing it. */
         if (BYTESCAPTURED(model, *ip, hlen))
            model->ArgusOptionIndicator = ArgusParseIPOptions (model, (unsigned char *) (ip + 1), ArgusOptionLen);
      } else
         model->ArgusOptionIndicator = 0;

      model->ArgusThisLength  = len;

      if (model->ArgusFlowKey & ARGUS_FLOW_KEY_CLASSIC5TUPLE) {
         bzero ((char *)model->ArgusThisFlow, sizeof(*model->ArgusThisFlow));
         model->ArgusThisFlow->hdr.type             = ARGUS_FLOW_DSR;
         model->ArgusThisFlow->hdr.subtype          = ARGUS_FLOW_CLASSIC5TUPLE;
         model->ArgusThisFlow->hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV4;
         model->ArgusThisFlow->hdr.argus_dsrvl8.len  = 5;

         proto = ip->ip_p;

         if (!fragment_key) {
            if (proto == IPPROTO_AH) {
               struct AHHeader *ah = (struct AHHeader *) nxtHdr;

               model->ArgusThisEncaps |= ARGUS_ENCAPS_AH;

               if (STRUCTCAPTURED(model, *ah)) {
                  proto = ah->nxt;
                  nxtHdr = (unsigned char *)(ah + 1);
               }
            }

            model->ArgusThisUpHdr = nxtHdr;

            switch (proto) {
               case IPPROTO_TCP: {
                  model->ArgusThisFlow->ip_flow.smask = 0;
                  model->ArgusThisFlow->ip_flow.dmask = 0;
                  if (fragmented || len >= sizeof (struct tcphdr)) {
                     struct tcphdr *tp = (struct tcphdr *) nxtHdr;
                     if (BYTESCAPTURED(model, *tp, 4)) {
                        sport = ntohs(tp->th_sport);
                        dport = ntohs(tp->th_dport);
                     }
                  }
                  break;
               } 
                case IPPROTO_UDP: {
                   model->ArgusThisFlow->ip_flow.smask = 0;
                   model->ArgusThisFlow->ip_flow.dmask = 0;
                    if (fragmented || len >= sizeof (struct udphdr)) {
                      struct udphdr *up = (struct udphdr *) nxtHdr;
                      if (BYTESCAPTURED(model, *up, 4)) {
                         sport = ntohs(up->uh_sport);
                         dport = ntohs(up->uh_dport);
                      }
                      /* "len" is derived from the IP header's ip_len field, not the actual
                       * number of captured bytes -- must separately confirm the 2 padding
                       * bytes immediately after the UDP header are within the captured
                       * snapshot before reading them. */
                      if (((sport == 53) || (dport == 53)) &&
                          BYTESCAPTURED(model, *up, sizeof(struct udphdr) + 2)) {
                         unsigned short pad = ntohs(*(u_int16_t *)(up + 1));
                         bcopy(&pad, &model->ArgusThisFlow->ip_flow.smask, 2);
                      }
                   }
                   break;
               }

               case IPPROTO_ESP:
                  retn = ArgusCreateESPFlow (model, ip);
                  return (retn);

               case IPPROTO_ICMP:
                  retn = ArgusCreateICMPFlow (model, ip);
                  return (retn);

               case IPPROTO_IGMP:
                  retn = ArgusCreateIGMPFlow (model, ip);
                  return (retn);

               default:
                  break;
            }

            if (model->ArgusFlowType == ARGUS_BIDIRECTIONAL)
               if ((tip->ip_src.s_addr > tip->ip_dst.s_addr) ||
                   ((tip->ip_src.s_addr == tip->ip_dst.s_addr) &&
                    sport < dport))
                  model->state |= ARGUS_DIRECTION;

            if (model->state & ARGUS_DIRECTION) {
               model->ArgusThisFlow->hdr.subtype     |= ARGUS_REVERSE;
               model->ArgusThisFlow->ip_flow.ip_src   = tip->ip_dst.s_addr;
               model->ArgusThisFlow->ip_flow.ip_dst   = tip->ip_src.s_addr;
                  model->ArgusThisFlow->ip_flow.sport = dport;
               model->ArgusThisFlow->ip_flow.dport    = sport;
            } else {
               model->ArgusThisFlow->ip_flow.ip_src   = tip->ip_src.s_addr;
               model->ArgusThisFlow->ip_flow.ip_dst   = tip->ip_dst.s_addr;
               model->ArgusThisFlow->ip_flow.sport    = sport;
               model->ArgusThisFlow->ip_flow.dport    = dport;
            }

            model->ArgusThisFlow->ip_flow.ip_p        = proto;
            model->ArgusThisFlow->ip_flow.tp_p        = tp_p;

         } else {
            if (model->ArgusFlowType == ARGUS_BIDIRECTIONAL) {
               if (tip->ip_src.s_addr > tip->ip_dst.s_addr) {
                  model->state |= ARGUS_DIRECTION;
                  model->ArgusThisFlow->hdr.argus_dsrvl8.qual |= ARGUS_DIRECTION;
                  model->ArgusThisFlow->hdr.subtype           |= ARGUS_REVERSE;
               }
            }

            model->ArgusThisFlow->hdr.argus_dsrvl8.qual |= ARGUS_FRAGMENT;

            if (model->state & ARGUS_DIRECTION) {
               model->ArgusThisFlow->frag_flow.ip_dst = tip->ip_src.s_addr;
               model->ArgusThisFlow->frag_flow.ip_src = tip->ip_dst.s_addr;
            } else {
               model->ArgusThisFlow->frag_flow.ip_src = tip->ip_src.s_addr;
               model->ArgusThisFlow->frag_flow.ip_dst = tip->ip_dst.s_addr;
            }
            model->ArgusThisFlow->frag_flow.ip_p      = proto;
            model->ArgusThisFlow->frag_flow.ip_id     = tip->ip_id;
         }

      } else {
         if (model->ArgusFlowKey & ARGUS_FLOW_KEY_LAYER_3_MATRIX) {
            model->ArgusThisFlow->hdr.type             = ARGUS_FLOW_DSR;
            model->ArgusThisFlow->hdr.subtype          = ARGUS_FLOW_LAYER_3_MATRIX;
            model->ArgusThisFlow->hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV4;
            model->ArgusThisFlow->hdr.argus_dsrvl8.len  = 3;

            switch (model->ArgusFlowType) {
               case ARGUS_UNIDIRECTIONAL:
                  break;
               case ARGUS_BIDIRECTIONAL: {
                  if (tip->ip_src.s_addr > tip->ip_dst.s_addr)
                     model->state |= ARGUS_DIRECTION;
                  break;
               }
            }

            if (model->state & ARGUS_DIRECTION) {
               model->ArgusThisFlow->ip_flow.ip_src   = tip->ip_dst.s_addr;
               model->ArgusThisFlow->ip_flow.ip_dst   = tip->ip_src.s_addr;
            } else {
               model->ArgusThisFlow->ip_flow.ip_src   = tip->ip_src.s_addr;
               model->ArgusThisFlow->ip_flow.ip_dst   = tip->ip_dst.s_addr;
            }
         }
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (9, "ArgusCreateIPv4Flow (0x%x, 0x%x) returning 0x%x\n", model, ip, retn);
#endif 

   return (retn);
}

#if !defined(IPOPT_RA)
#define IPOPT_RA	148
#endif

unsigned short
ArgusParseIPOptions (struct ArgusModelerStruct *model, unsigned char *ptr, int len)
{
   unsigned short retn = 0;
   int offset = 0;

   /* F-18 fix: this function previously took only a raw pointer/length with no
    * reference to the model/captured-buffer end, relying entirely on the
    * caller's one-time BYTESCAPTURED(model, *ip, hlen) check. That check bounds
    * the total options region assuming it's well-formed, but a crafted option's
    * own length byte (ptr[1]) can still walk `ptr` past the actually-captured
    * buffer while staying within `len`'s bookkeeping. Re-validate each byte
    * access against the real captured end before reading it. */
   for (; len > 0; ptr += offset, len -= offset) {
      if (!BYTESCAPTURED(model, *ptr, 1))
         break;

      switch (*ptr) {
         case IPOPT_EOL:      break;
         case IPOPT_NOP:      break;
         case IPOPT_RA:       retn |= ARGUS_RTRALERT; break;
         case IPOPT_TS:       retn |= ARGUS_TIMESTAMP; break;
         case IPOPT_RR:       retn |= ARGUS_RECORDROUTE; break;
         case IPOPT_SECURITY: retn |= ARGUS_SECURITY; break;
         case IPOPT_LSRR:     retn |= ARGUS_LSRCROUTE; break;
         case IPOPT_SSRR:     retn |= ARGUS_SSRCROUTE; break;
         case IPOPT_SATID:    retn |= ARGUS_SATID; break;
         default:             break;
      }

      if ((*ptr == IPOPT_EOL) || (*ptr == IPOPT_NOP))
         offset = 1;
      else {
         if (!BYTESCAPTURED(model, *ptr, 2))
            break;
         offset = ptr[1];
         if (!(offset && (offset <= len)))
            break;
      }
   }

   return (retn);
}

void
setArgusHashTableSize (struct ArgusModelerStruct *model, int value)
{
   if (model != NULL) {
      model->ArgusHashTableSize = value;
   }
}

void
setArgusIpTimeout (struct ArgusModelerStruct *model, int value)
{
   if (model != NULL) {
      model->ArgusIPTimeout = value;
   }
}

void
setArgusTcpTimeout (struct ArgusModelerStruct *model, int value)
{
   if (model != NULL) {
      model->ArgusTCPTimeout = value;
   }
}

void
setArgusTcpFallowTimeout (struct ArgusModelerStruct *model, int value)
{
   if (model != NULL) {
      /* The separate TCP fallow queue has its own configuration limit. */
      if ((value < 0) || (value > ARGUS_MAX_TCP_FALLOW)) {
         ArgusLog (LOG_ERR, "setArgusTcpFallowTimeout: value %d out of range [0, %d]\n",
                   value, ARGUS_MAX_TCP_FALLOW);
         return;
      }
      model->ArgusTCPFallowTimeout = value;
   }
}

void
setArgusIcmpTimeout (struct ArgusModelerStruct *model, int value)
{
   if (model != NULL) {
      model->ArgusICMPTimeout = value;
   }
}

void
setArgusIgmpTimeout (struct ArgusModelerStruct *model, int value)
{
   if (model != NULL) {
      model->ArgusIGMPTimeout = value;
   }
}

void
setArgusFragTimeout (struct ArgusModelerStruct *model, int value)
{
   if (model != NULL) {
      model->ArgusFRAGTimeout = value;
   }
}

void
setArgusArpTimeout (struct ArgusModelerStruct *model, int value)
{
   if (model != NULL) {
      model->ArgusARPTimeout = value;
   }
}

void
setArgusOtherTimeout (struct ArgusModelerStruct *model, int value)
{
   if (model != NULL) {
      model->ArgusOtherTimeout = value;
   }
}

void
setArgusTunnelParsing(struct ArgusModelerStruct *model, char *optarg)
{
   if (model != NULL) {
      if (optarg && strlen(optarg)) {
         if (!(strcasecmp(optarg, "yes"))) {
            model->ArgusTunnelParsing = 1;
         } else {
            model->ArgusTunnelParsing = 0;
         }
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug(4, "setArgusTunnelParsing(%p, '%s'): called\n", model, optarg);
#endif
}

void
setArgusTunnelInformation(struct ArgusModelerStruct *model, char *optarg)
{
   if (model != NULL) {
      if (optarg && strlen(optarg)) {
         if (!(strcasecmp(optarg, "yes"))) {
            model->ArgusTunnelInfo = 1;
         } else {
            model->ArgusTunnelInfo = 0;
         }
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug(4, "setArgusTunnelInformation(%p, '%s'): called\n", model, optarg);
#endif
}


int
getArgusHashTableSize (struct ArgusModelerStruct *model)
{
   return(model->ArgusHashTableSize);
}

int
getArgusmflag (struct ArgusModelerStruct *model)
{
   return(model->Argusmflag);
}


void
setArgusFlowType (struct ArgusModelerStruct *model, int value)
{
   model->ArgusFlowType = value;
}

void
setArgusFlowKey (struct ArgusModelerStruct *model, int value)
{
   model->ArgusFlowKey |= value;
}

void
setArgusSynchronize (struct ArgusModelerStruct *model, int value)
{
   model->ArgusSelfSynchronize = value;
}


void
setArgusmflag (struct ArgusModelerStruct *model, int value)
{
   model->Argusmflag = value;
}

int
getArgusGenerateTime(struct ArgusModelerStruct *model)
{
   return (model->ArgusGenerateTime);
}

void
setArgusGenerateTime(struct ArgusModelerStruct *model, int value)
{
   model->ArgusGenerateTime = value;
}

int
getArgusGeneratePacketSize(struct ArgusModelerStruct *model)
{
   return (model->ArgusGeneratePacketSize);
}

void
setArgusGeneratePacketSize(struct ArgusModelerStruct *model, int value)
{
   model->ArgusGeneratePacketSize = value;
}


int
getArgusGeneratePacketSizeHisto(struct ArgusModelerStruct *model)
{
   return (model->ArgusGeneratePacketSizeHisto);
}

void
setArgusGeneratePacketSizeHisto(struct ArgusModelerStruct *model, int value)
{
   model->ArgusGeneratePacketSizeHisto = value;
}

int
getArgusKeystroke(struct ArgusModelerStruct *model)
{
   return (model->ArgusKeyStroke.status);
}

void
setArgusKeystroke(struct ArgusModelerStruct *model, int value)
{
   model->ArgusKeyStroke.status = value;
}

#if !defined(HAVE_STRTOF) && !defined(CYGWIN)
float strtof (char *, char **);
#endif


void
setArgusKeystrokeVariable(struct ArgusModelerStruct *model, char *kstok)
{
   float fval = 0;
   long ival = 0;
   char *tptr;

   if (!(strncasecmp(kstok, "DC_MIN=", 6))) {
      ival = strtol(&kstok[7], (char **)&tptr, 10);
      model->ArgusKeyStroke.dc_min = ival;
   } else
   if (!(strncasecmp(kstok, "DC_MAX=", 6))) {
      ival = strtol(&kstok[7], (char **)&tptr, 10);
      model->ArgusKeyStroke.dc_max = ival;
   } else
   if (!(strncasecmp(kstok, "GS_MAX=", 6))) {
      ival = strtol(&kstok[7], (char **)&tptr, 10);
      model->ArgusKeyStroke.gs_max = ival;
   } else
   if (!(strncasecmp(kstok, "DS_MIN=", 6))) {
      ival = strtol(&kstok[7], (char **)&tptr, 10);
      model->ArgusKeyStroke.ds_min = ival;
   } else
   if (!(strncasecmp(kstok, "DS_MAX=", 6))) {
      ival = strtol(&kstok[7], (char **)&tptr, 10);
      model->ArgusKeyStroke.ds_max = ival;
   } else
   if (!(strncasecmp(kstok, "IC_MIN=", 6))) {
      ival = strtol(&kstok[7], (char **)&tptr, 10);
      model->ArgusKeyStroke.ic_min = ival;
   } else
   if (!(strncasecmp(kstok, "LCS_MAX=", 7))) {
      ival = strtol(&kstok[8], (char **)&tptr, 10);
      model->ArgusKeyStroke.lcs_max = ival;
   } else
   if (!(strncasecmp(kstok, "GPC_MAX=", 7))) {
      ival = strtol(&kstok[8], (char **)&tptr, 10);
      model->ArgusKeyStroke.gpc_max = ival;
   } else
   if (!(strncasecmp(kstok, "ICR_MIN=", 7))) {
      fval = strtof(&kstok[8], (char **)&tptr);
      model->ArgusKeyStroke.icr_min = fval;
   } else
   if (!(strncasecmp(kstok, "ICR_MAX=", 7))) {
      fval = strtof(&kstok[8], (char **)&tptr);
      model->ArgusKeyStroke.icr_max = fval;
   }

}

int
getArgusOSFingerPrinting (struct ArgusModelerStruct *model)
{
   return(model->ArgusOSFingerPrinting);
}
 
void
setArgusOSFingerPrinting (struct ArgusModelerStruct *model, int value)
{
   model->ArgusOSFingerPrinting = value;
}

int
getArgusEncapsCapture (struct ArgusModelerStruct *model)
{
   return(model->ArgusEncapsCapture);
}

void
setArgusEncapsCapture (struct ArgusModelerStruct *model, char *optarg)
{
   if (model != NULL) {
      if (optarg && strlen(optarg)) {
         if (!(strcasecmp(optarg, "yes"))) {
            model->ArgusEncapsCapture = 1;
         } else {
            model->ArgusEncapsCapture = 0;
         }
      }
   }
}

void
setArgusControlPlaneProtocols(struct ArgusModelerStruct *model, char *optarg)
{
   if (model->cps == NULL)
      if ((model->cps = (struct ArgusControlProtocols *) ArgusCalloc (1, sizeof (struct ArgusControlProtocols))) == NULL)
         ArgusLog (LOG_ERR, "setArgusControlPlaneProtocols () ArgusCalloc error %s\n", strerror(errno));

   if (optarg && strlen(optarg)) {
      char *str = strdup(optarg);
      char *sptr = str, *tok, *saveptr = NULL;

      while ((tok = strtok_r(sptr, ",\t\n", &saveptr)) != NULL) {
         char *proto = NULL;
         int port = 0;
         char *ptr;

         if ((ptr = strchr(tok, ':')) != NULL) {
            proto = tok;
            *ptr++ = '\0';
            tok = ptr;
         }

         if (isdigit((int)*tok)) {
            if (sscanf((char *)tok, "%d", (int *) &port) != 1)
               ArgusLog (LOG_ERR, "setArgusControlPlaneProtocols () format error %s\n", optarg);

         } else {
#if !defined(CYGWIN)
            struct servent *sv = NULL;
            if ((sv = getservbyname(tok, proto)) != NULL) {
               port = ntohs(sv->s_port);
            }
#endif
         }
         if (proto) {
            if (!(strncmp(proto, "tcp", 3))) model->cps->tcpport[port] = 1;  else
            if (!(strncmp(proto, "udp", 3))) model->cps->udpport[port] = 1; 
         } else {
            model->cps->tcpport[port] = 1; 
            model->cps->udpport[port] = 1; 
         }
         sptr = NULL;
      }

      free(str);
   }
}

int
getArgusTunnelDiscovery (struct ArgusModelerStruct *model)
{
   return(model->ArgusTunnelDiscovery);
}
 
void
setArgusTunnelDiscovery (struct ArgusModelerStruct *model, int value)
{
   model->ArgusTunnelDiscovery = value;
}

int
getArgusTrackDuplicates (struct ArgusModelerStruct *model)
{
   return(model->ArgusTrackDuplicates);
}

void
setArgusTrackDuplicates (struct ArgusModelerStruct *model, int value)
{
   model->ArgusTrackDuplicates = value;
}

int
getArgusUserDataLen (struct ArgusModelerStruct *model)
{
   return (model->ArgusUserDataLen);
}

void
setArgusUserDataLen (struct ArgusModelerStruct *model, int value)
{
   model->ArgusUserDataLen = value;
}

int
getArgusMajorVersion(struct ArgusModelerStruct *model) {
   return (model->ArgusMajorVersion);
}

void
setArgusMajorVersion(struct ArgusModelerStruct *model, int value)
{
   model->ArgusMajorVersion = value;
}

int
getArgusMinorVersion(struct ArgusModelerStruct *model) {
   return (model->ArgusMinorVersion);
}

void
setArgusMinorVersion(struct ArgusModelerStruct *model, int value)
{
   model->ArgusMinorVersion = value;
}

struct timeval *
getArgusFarReportInterval(struct ArgusModelerStruct *model) {
   return (&model->ArgusFarReportInterval);
}

unsigned int
getArgusLocalNet(struct ArgusModelerStruct *model) {
   return (model->ArgusLocalNet);
}

unsigned int
getArgusNetMask(struct ArgusModelerStruct *model) {
   return (model->ArgusNetMask);
}

void
setArgusLocalNet(struct ArgusModelerStruct *model, unsigned int value)
{
   model->ArgusLocalNet = value;
}

int
getArgusResponseStatus(struct ArgusModelerStruct *model) {
   return (model->ArgusResponseStatus);
}
 
void
setArgusResponseStatus(struct ArgusModelerStruct *model, int value)
{
   model->ArgusResponseStatus = value;
}

int
getArgusIpTimeout(struct ArgusModelerStruct *model) {
   return (model->ArgusIPTimeout);
}

int
getArgusTcpTimeout(struct ArgusModelerStruct *model) {
   return (model->ArgusTCPTimeout);
}

int
getArgusIcmpTimeout(struct ArgusModelerStruct *model) {
   return (model->ArgusICMPTimeout);
}

int
getArgusIgmpTimeout(struct ArgusModelerStruct *model) {
   return (model->ArgusIGMPTimeout);
}

int
getArgusFragTimeout(struct ArgusModelerStruct *model) {
   return (model->ArgusFRAGTimeout);
}

int
getArgusArpTimeout(struct ArgusModelerStruct *model) {
   return (model->ArgusARPTimeout);
}

int
getArgusOtherTimeout(struct ArgusModelerStruct *model) {
   return (model->ArgusOtherTimeout);
}



struct timeval *
getArgusQueueInterval(struct ArgusModelerStruct *model) {
   return (&model->ArgusQueueInterval);
}

struct timeval *
getArgusListenInterval(struct ArgusModelerStruct *model) {
   return (&model->ArgusListenInterval);
}


#include <string.h>
#include <ctype.h>
#include <math.h>

void
setArgusFarReportInterval (struct ArgusModelerStruct *model, char *value)
{
   ArgusParseInterval(&model->ArgusFarReportInterval, value, ARGUS_FRACTION_TIME);
}

int
getArgusAflag (struct ArgusModelerStruct *model)
{
   return (model->ArgusAflag);
}

void
setArgusAflag(struct ArgusModelerStruct *model, int value)
{
   model->ArgusAflag = value;
}

int
getArgusTCPflag(struct ArgusModelerStruct *model) {
   return (model->ArgusTCPflag);
}

void
setArgusTCPflag(struct ArgusModelerStruct *model, int value)
{
   model->ArgusTCPflag = value;
}

int
getArgusHashflag(struct ArgusModelerStruct *model) {
   return (model->ArgusHashflag);
}

void
setArgusHashflag(struct ArgusModelerStruct *model, int value)
{
   model->ArgusHashflag = value;
}

int
getArgusCreationTime(struct ArgusModelerStruct *model) {
   return (model->ArgusCreationTime);
}

void
setArgusCreationTime(struct ArgusModelerStruct *model, int value)
{
   model->ArgusCreationTime = value;
}

int
getArgusdflag(struct ArgusModelerStruct *model) {
   return (Argusdflag);
}

void
setArgusdflag(struct ArgusModelerStruct *model, int value)
{
   if (Argusdflag && !(value)) {
   }
 
   if (value) {
   }
 
   Argusdflag = value;
}

void
setArgusLink(struct ArgusModelerStruct *model, unsigned int value)
{
   model->ArgusLink = value;
}

void
setArgusNetMask(struct ArgusModelerStruct *model, unsigned int value)
{
   model->ArgusNetMask = value;
}

void
setArgusTimeReport(struct ArgusModelerStruct *model, int value)
{
   model->ArgusReportAllTime = value;
}
