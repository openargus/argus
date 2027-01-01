/*
 * Argus-5.0 Software.  Argus files - Utilities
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
 * $Id: //depot/gargoyle/argus/argus/ArgusUtil.c#13 $
 * $DateTime: 2016/06/07 14:21:31 $
 * $Change: 3159 $
 */

/* ArgusUtil.c */

#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif

#define _GNU_SOURCE

#if !defined(ArgusUtil)
#define ArgusUtil
#endif

#include <stdlib.h>
#include <inttypes.h>
#include <stddef.h>
#include <limits.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <math.h>
#include <float.h>
#include <ctype.h>

#if defined(HAVE_SYS_VFS_H)
#include <sys/vfs.h>
#else
#include <sys/param.h>
#include <sys/mount.h>
#endif


#if defined(ARGUS_THREADS)
#include <pthread.h>
#include <signal.h>
#endif 

#if defined(ARGUS_SASL)
#include <sasl/sasl.h>
#endif 

#define Argus_Parser

#include <argus_compat.h>
#include <argus_parser.h>

#include <ArgusModeler.h>
#include <ArgusEvents.h>
#include <argus_dscodepoints.h>
#include <argus_encapsulations.h>
#include "ArgusTimeDiff.h"
#include "ArgusAesHash.h"

#if defined(ARGUS_THREADS)
void
ArgusBlockControlSignals(void)
{
   /* Leave synchronous faults deliverable on the thread that faulted. */
   sigset_t signals;
   sigemptyset(&signals);
   sigaddset(&signals, SIGTERM);
   sigaddset(&signals, SIGINT);
   sigaddset(&signals, SIGHUP);
   sigaddset(&signals, SIGUSR1);
   sigaddset(&signals, SIGUSR2);
   int err = pthread_sigmask(SIG_BLOCK, &signals, NULL);
   if (err)
      ArgusLog(LOG_ERR, "Cannot block worker control signals: %s", strerror(err));
}
#endif

/* Configuration is parsed before a capture handle chooses its precision.
 * Use the same units as ArgusTimeDiff, including for decimal intervals. */
void
ArgusParseInterval(struct timeval *interval, const char *value, int scale)
{
   char *end;
   double whole;
   errno = 0;
   double seconds = strtod(value, &end);
   if (end == value || errno == ERANGE || !isfinite(seconds) || seconds < 0 || seconds > INT_MAX)
      ArgusLog(LOG_ERR, "Invalid report interval '%s'", value);
   while (isspace((unsigned char)*end))
      end++;
   if (*end)
      ArgusLog(LOG_ERR, "Invalid report interval '%s'", value);
   long fraction = lround(modf(seconds, &whole) * scale);
   interval->tv_sec = (long)whole + fraction / scale;
   interval->tv_usec = fraction % scale;
}

struct ArgusListStruct *
ArgusNewList ()
{
   struct ArgusListStruct *retn = NULL;
 
   if ((retn = (struct ArgusListStruct *) ArgusCalloc (1, sizeof (struct ArgusListStruct))) != NULL) {
      retn->start = NULL;
      retn->count = 0;
#if defined(ARGUS_THREADS)
      pthread_mutex_init(&retn->lock, NULL);
      pthread_cond_init(&retn->cond, NULL);
#endif
   }

#ifdef ARGUSDEBUG
   ArgusDebug (4, "ArgusNewList () returning %p\n", retn);
#endif
   return (retn);
}

void
ArgusDeleteList (struct ArgusListStruct *list, int type)
{
   if (list) {
#ifdef ARGUSDEBUG
      ArgusDebug (4, "ArgusDeleteList (%p, %d) %d items on list\n", list, type, list->count);
#endif
      while (list->start) {
         struct ArgusListRecord *retn = ArgusPopFrontList(list, ARGUS_LOCK);
         switch (type) {
             case ARGUS_RFILE_LIST: {
                struct ArgusRfileStruct *rfile = (struct ArgusRfileStruct *) retn;
                if (rfile->name != NULL)
                   free(rfile->name);
                ArgusFree(retn);
                break;
             }

             case ARGUS_WFILE_LIST: {
                struct ArgusWfileStruct *wfile = (struct ArgusWfileStruct *) retn;
                if (wfile->filename != NULL)
                   free(wfile->filename);
                if (wfile->filter != NULL)
                   free(wfile->filter);
                ArgusFree(retn);
                break;
             }

             case ARGUS_DEVICE_LIST: {
                struct ArgusDeviceStruct *device = (struct ArgusDeviceStruct *) retn;

                if (device->published != NULL)
                   ArgusFree(device->published);

                if (device->list != NULL)
                   ArgusDeleteList(device->list, ARGUS_DEVICE_LIST);
                free(device->name);
                free(device->dltname);
                ArgusFree(retn);
                break;
             }

             case ARGUS_OUTPUT_LIST:
                ArgusFreeListRecord(retn);
                break;

             case ARGUS_EVENT_LIST: {
                struct ArgusEventRecordStruct *event = (struct ArgusEventRecordStruct *) retn;
                if (event->entry != NULL) free(event->entry);
                if (event->method != NULL) free(event->method);
                if (event->filename != NULL) free(event->filename);

                ArgusFree(retn);
                break;
            }

             case ARGUS_BIND_ADDR_LIST: {
                struct ArgusBindAddrStruct *baddr = (struct ArgusBindAddrStruct *) retn;
                if (baddr->addr != NULL) {
                   free(baddr->addr);
                }
                ArgusFree(retn);
                break;
            }
         }
      }
#if defined(ARGUS_THREADS)
      pthread_cond_destroy(&list->cond);
      pthread_mutex_destroy(&list->lock);
#endif
      ArgusFree (list);
   }

#ifdef ARGUSDEBUG
   ArgusDebug (4, "ArgusDeleteList (%p, %d) returning\n", list, type);
#endif
}

int
ArgusListEmpty (struct ArgusListStruct *list)
{
   return (list->count == 0);
}

int
ArgusGetListCount(struct ArgusListStruct *list)
{
   return (list->count);
}


int
ArgusPushFrontList(struct ArgusListStruct *list, struct ArgusListRecord *rec, int lstat)
{
   int retn = 0;

   if (list && rec) {
#if defined(ARGUS_THREADS)
      if (lstat)
         pthread_mutex_lock(&list->lock);
#endif
      if (list->start) {
         rec->nxt = list->start;
      } else {
         rec->nxt = NULL;
      }
      list->start = (struct ArgusListObjectStruct *) rec;
      if (list->end == NULL)
         list->end = (struct ArgusListObjectStruct *) rec;
      list->count++;
      list->pushed++;
#if defined(ARGUS_THREADS)
      if (lstat)
         pthread_mutex_unlock(&list->lock);
#endif
      retn++;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (6, "ArgusPushFrontList (%p, %p, %d) returning %p\n", list, rec, lstat);
#endif

   return (retn);
}

int
ArgusPushBackList(struct ArgusListStruct *list, struct ArgusListRecord *rec, int lstat)
{
   int retn = 0;

   if (list && rec) {
      rec->nxt = NULL;
   
#if defined(ARGUS_THREADS)
      if (lstat)
         pthread_mutex_lock(&list->lock);
#endif
      if (list->end) {
         list->end->nxt = (struct ArgusListObjectStruct *) rec;
      } else {
         list->start = (struct ArgusListObjectStruct *) rec;
      }
      list->end = (struct ArgusListObjectStruct *) rec;
      list->count++;
      list->pushed++;
#if defined(ARGUS_THREADS)
      if (lstat)
         pthread_mutex_unlock(&list->lock);
#endif
      retn++;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (6, "ArgusPushBackList (%p, %p, %d) returning %d\n", list, rec, lstat, retn);
#endif

   return (retn);
}


void
ArgusLoadList(struct ArgusListStruct *l1, struct ArgusListStruct *l2)
{
   if (l1 && l2) {
      int count;
#if defined(ARGUS_THREADS)
      pthread_mutex_lock(&l1->lock);
      pthread_mutex_lock(&l2->lock);
#endif
      count = l1->count;

      if (l2->start == NULL)
         l2->start = l1->start;
      else
         l2->end->nxt = l1->start;

      l2->end = l1->end;
      l2->count += count;

      l1->start = NULL;
      l1->end = NULL;
      l1->loaded += count;
      l1->count = 0;

#if defined(ARGUS_THREADS)
      pthread_cond_broadcast(&l1->cond); /* producers waiting for queue capacity */
      pthread_mutex_unlock(&l2->lock);
      pthread_mutex_unlock(&l1->lock);
#endif

#ifdef ARGUSDEBUG
   ArgusDebug (5, "ArgusLoadList (%p, %p) load %d objects\n", l1, l2, count);
#endif
   }
}


struct ArgusListRecord *
ArgusPopFrontList(struct ArgusListStruct *list, int lstat)
{
   struct ArgusListRecord *retn = NULL;

#if defined(ARGUS_THREADS)
   if (lstat)
      pthread_mutex_lock(&list->lock);
#endif
   if ((retn = (struct ArgusListRecord *) list->start)) {
      list->start = retn->nxt;
      list->count--;
      list->popped++;
      if (list->start == NULL) {
         list->end = NULL;
         if (list->count != 0)
            ArgusLog (LOG_ERR, "ArgusPopFrontList(%p, %d) list empty count is %d\n", list, lstat, list->count);
      }
   }
#if defined(ARGUS_THREADS)
   if (lstat)
      pthread_mutex_unlock(&list->lock);
#endif

#ifdef ARGUSDEBUG
   ArgusDebug (9, "ArgusPopFrontList (%p) returning\n", retn);
#endif

   return (retn);
}


struct ArgusQueueStruct *
ArgusNewQueue ()
{
   struct ArgusQueueStruct *retn =  NULL;

   if ((retn = (struct ArgusQueueStruct *) ArgusCalloc (1, sizeof (struct ArgusQueueStruct))) != NULL) {
      retn->count = 0;
#if defined(ARGUS_THREADS)
      pthread_mutex_init(&retn->lock, NULL);
#endif
      retn->start = NULL;
      retn->end   = NULL;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (4, "ArgusNewQueue () returning %p\n", retn);
#endif

   return (retn);
}

void
ArgusDeleteQueue (struct ArgusQueueStruct *queue)
{
   struct ArgusQueueHeader *obj = NULL;

   if (queue != NULL) {
#if defined(ARGUS_THREADS)
      pthread_mutex_lock(&queue->lock); 
#endif

#ifdef ARGUSDEBUG
      if (queue->count > 0) 
         ArgusDebug (1, "ArgusDeleteQueue (%p) contains %d items\n", queue, queue->count);
#endif
      while ((obj = ArgusPopQueue(queue, ARGUS_NOLOCK))) {
         if (obj->status == ARGUS_QUEUE_INTERFACE_MAR)
            ArgusFinishInterfaceMarker(obj, NULL);
         else
            ArgusFree(obj);
      }

      if (queue->array != NULL) {
         ArgusFree(queue->array);
         queue->array = NULL;
      }

#if defined(ARGUS_THREADS)
      pthread_mutex_unlock(&queue->lock); 
#endif

#if defined(ARGUS_THREADS)
      pthread_mutex_destroy(&queue->lock);
#endif
      ArgusFree(queue);
   }

#ifdef ARGUSDEBUG
   ArgusDebug (4, "ArgusDeleteQueue (%p) returning\n", queue);
#endif
}



int
ArgusGetQueueCount(struct ArgusQueueStruct *queue)
{

#ifdef ARGUSDEBUG
   ArgusDebug (10, "ArgusGetQueueCount (%p) returning %d\n", queue, queue->count);
#endif

   return (queue->count);
}


void
ArgusPushQueue(struct ArgusQueueStruct *queue, struct ArgusQueueHeader *obj, int type)
{
#if defined(ARGUS_THREADS)
   if (type == ARGUS_LOCK)
      pthread_mutex_lock(&queue->lock); 
#endif
   if (queue->report_clock) {
      /* Newest at start, oldest at end. In-order insertion is O(1).
       * An asynchronous observation or buffered packet can arrive late. */
      if (obj->queue) ArgusLog(LOG_ERR, "%s: entry is already queued", __func__);
      if (obj->status != ARGUS_QUEUE_INTERFACE_MAR) obj->qtime = *queue->report_clock;
      struct ArgusQueueHeader *before = queue->start;
      if (before) {
         while (timercmp(&before->qtime, &obj->qtime, >)) {
            before = before->nxt;
            if (before == queue->start) break;
         }
         obj->nxt = before;
         obj->prv = before->prv;
         before->prv->nxt = obj;
         before->prv = obj;
         if (!timercmp(&queue->start->qtime, &obj->qtime, >)) queue->start = obj;
      } else {
         queue->start = obj->nxt = obj->prv = obj;
      }
      obj->queue = queue;
      queue->count++;
      queue->end = queue->start->prv;
   } else if ((ArgusAddToQueue (queue, obj, ARGUS_NOLOCK)) > 0) {
      queue->start = queue->start->prv;
      queue->end   = queue->start->prv;
   }

#if defined(ARGUS_THREADS)
   if (type == ARGUS_LOCK)
      pthread_mutex_unlock(&queue->lock); 
#endif

#ifdef ARGUSDEBUG
   ArgusDebug (10, "ArgusPushQueue (%p, %p) returning\n", queue, obj);
#endif
}


int
ArgusAddToQueue(struct ArgusQueueStruct *queue, struct ArgusQueueHeader *obj, int type)
{
   int retn = 0;

   if (queue && obj) {
      if (obj->queue == NULL) {
#if defined(ARGUS_THREADS)
         if (type == ARGUS_LOCK)
            pthread_mutex_lock(&queue->lock); 
#endif
         if (queue->start != NULL) {
            obj->prv = queue->start->prv;
            queue->start->prv = obj;
            obj->nxt = queue->start;
            obj->prv->nxt = obj;
         } else {
            queue->start = obj;
            obj->nxt = obj;
            obj->prv = obj;
         }
         queue->end = obj;
         queue->count++;
#if defined(ARGUS_THREADS)
         if (type == ARGUS_LOCK)
            pthread_mutex_unlock(&queue->lock); 
#endif
         obj->queue = queue;
         obj->qtime = ArgusModel->ArgusGlobalTime;

/*
         if (ArgusSourceTask->ArgusReadingOffLine)
            obj->qtime = ArgusModel->ArgusGlobalTime;
         else
            gettimeofday(&obj->qtime, 0L);
*/
         retn = 1;

      } else
         ArgusLog (LOG_ERR, "ArgusAddToQueue (%p, %p) obj in queue %p\n", queue, obj, obj->queue);
   } else
      ArgusLog (LOG_ERR, "ArgusAddToQueue (%p, %p) parameter error\n", queue, obj);

#ifdef ARGUSDEBUG
   ArgusDebug (10, "ArgusAddToQueue (%p, %p) returning %d\n", queue, obj, retn);
#endif

   return (retn);
}


struct ArgusQueueHeader *
ArgusPopQueue (struct ArgusQueueStruct *queue, int type)
{
   struct ArgusQueueHeader *retn = NULL;
   struct ArgusQueueHeader *obj = NULL;

   if (queue && queue->count) {
#if defined(ARGUS_THREADS)
      if (type == ARGUS_LOCK)
         pthread_mutex_lock(&queue->lock); 
#endif
      if ((obj = (struct ArgusQueueHeader *) queue->start) != NULL) {
         queue->count--;

         if (queue->count) {
            if (queue->start == obj)
               queue->start = obj->nxt;

            obj->prv->nxt = obj->nxt;
            obj->nxt->prv = obj->prv;

            queue->end    = queue->start->prv;

         } else {
            queue->start = NULL;
            queue->end   = NULL;
         }
      }
#if defined(ARGUS_THREADS)
      if (type == ARGUS_LOCK)
         pthread_mutex_unlock(&queue->lock); 
#endif

      if (obj != NULL) {
         obj->prv = NULL;
         obj->nxt = NULL;
         obj->queue = NULL;
         retn = obj;
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (10, "ArgusPopQueue (%p) returning %p\n", queue, retn);
#endif
   
   return(retn);
}

struct ArgusQueueHeader *
ArgusPopBackQueue (struct ArgusQueueStruct *queue, int type)
{
   struct ArgusQueueHeader *retn = NULL;
   struct ArgusQueueHeader *obj = NULL;

   if (queue && queue->count) {
#if defined(ARGUS_THREADS)
      if (type == ARGUS_LOCK)
         pthread_mutex_lock(&queue->lock);
#endif
      if ((obj = (struct ArgusQueueHeader *) queue->end) != NULL) {
         queue->count--;

         if (queue->count) {
            if (queue->start == obj)
               queue->start = obj->nxt;

            obj->prv->nxt = obj->nxt;
            obj->nxt->prv = obj->prv;

            queue->end    = queue->start->prv;

         } else {
            queue->start = NULL;
            queue->end   = NULL;
         }
      }
#if defined(ARGUS_THREADS)
      if (type == ARGUS_LOCK)
         pthread_mutex_unlock(&queue->lock);
#endif

      if (obj != NULL) {
         obj->prv = NULL;
         obj->nxt = NULL;
         obj->queue = NULL;
         retn = obj;
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (10, "ArgusPopBackQueue (%p) returning %p\n", queue, retn);
#endif

   return(retn);
}


struct ArgusQueueHeader *
ArgusRemoveFromQueue(struct ArgusQueueStruct *queue, struct ArgusQueueHeader *obj, int type)
{
   struct ArgusQueueHeader *retn = NULL;

   if ((queue != NULL) && (obj != NULL)) {
#if defined(ARGUS_THREADS)
      if (type == ARGUS_LOCK)
         pthread_mutex_lock(&queue->lock); 
#endif
      if (obj->queue == queue) {
         if (queue->count) {
            queue->count--;

            if (queue->count) {
               if (queue->start == obj)
                  queue->start = obj->nxt;

               obj->prv->nxt = obj->nxt;
               obj->nxt->prv = obj->prv;

               queue->end    = queue->start->prv;

            } else {
               queue->start = NULL;
               queue->end   = NULL;
            }
         }
         obj->prv = NULL;
         obj->nxt = NULL;
         obj->queue = NULL;
         retn = obj;
      }

#if defined(ARGUS_THREADS)
      if (type == ARGUS_LOCK)
         pthread_mutex_unlock(&queue->lock); 
#endif
   }

#ifdef ARGUSDEBUG
   ArgusDebug (10, "ArgusRemoveFromQueue (%p, %p) returning %p\n", queue, obj, obj);
#endif

   return (retn);
}

#include <stdio.h>
#include <errno.h>


void
ArgusProcessQueue(struct ArgusModelerStruct *model, struct ArgusQueueStruct *queue, int status)
{
   struct ArgusFlowStruct *obj = NULL;
 
   switch (status) {
      case ARGUS_STOP:
      case ARGUS_SHUTDOWN:
#ifdef ARGUSDEBUG
         ArgusDebug (3, "ArgusProcessQueue (%p, %d) Shuting Down with %d records\n", queue, status, queue->count);
#endif
         while (queue->count) {
            struct ArgusQueueHeader *entry = ArgusPopBackQueue(queue, ARGUS_LOCK);
            if (entry && entry->status == ARGUS_QUEUE_INTERFACE_MAR) {
               ArgusFinishInterfaceMarker(entry, model->ArgusOutputList);
            } else if ((obj = (struct ArgusFlowStruct *)entry) != NULL) {
               if (!(obj->status & ARGUS_RECORD_WRITTEN)) 
                  ArgusSendFlowRecord(model, obj, status);
               ArgusDeleteObject (obj);
            }
         }
         break;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusProcessQueue (%p, %d) returning\n", queue, status);
#endif
}

/* The limit is configured before capture threads start. Only allocation and
 * final destruction change the active count; queue moves and hits are free. */
static unsigned int ArgusFlowLimit = ARGUS_DEFAULT_FLOW_LIMIT;
static atomic_uint ArgusActiveFlows;
static atomic_ullong ArgusRefusedFlows;

void
setArgusFlowLimit(unsigned int limit)
{
   ArgusFlowLimit = limit;
}

struct ArgusFlowCacheStats
ArgusGetFlowCacheStats(void)
{
   struct ArgusFlowCacheStats stats;
   stats.active = atomic_load_explicit(&ArgusActiveFlows, memory_order_relaxed);
   stats.limit = ArgusFlowLimit;
   stats.refused = atomic_load_explicit(&ArgusRefusedFlows, memory_order_relaxed);
   return stats;
}

/* Optional history follows the flow in the same allocation. */
_Static_assert(_Alignof(struct ArgusFlowStruct) >= _Alignof(struct ArgusKeyStrokeData),
               "flow must align the trailing packet history");

struct ArgusFlowStruct *
ArgusAllocFlow(int keystroke)
{
   unsigned int active = atomic_load_explicit(&ArgusActiveFlows, memory_order_relaxed);
   while (active < ArgusFlowLimit) {
      if (atomic_compare_exchange_weak_explicit(&ArgusActiveFlows, &active, active + 1,
                                                memory_order_relaxed, memory_order_relaxed)) {
         size_t bytes = sizeof(struct ArgusFlowStruct);
         if (keystroke)
            bytes += sizeof(struct ArgusKeyStrokeData);
         struct ArgusFlowStruct *flow = ArgusMallocAligned(bytes, 64);
         if (flow != NULL) {
            memset(flow, 0, bytes);
            if (keystroke)
               flow->skey.data = (void *)(flow + 1);
            return flow;
         }
         atomic_fetch_sub_explicit(&ArgusActiveFlows, 1, memory_order_relaxed);
         ArgusLog(LOG_WARNING, "ArgusAllocFlow: could not allocate a flow object");
         return NULL;
      }
   }
   atomic_fetch_add_explicit(&ArgusRefusedFlows, 1, memory_order_relaxed);
   return NULL;
}

void
ArgusDeleteObject(struct ArgusFlowStruct *obj)
{
   if (obj) {
      struct ArgusNetworkStruct *net = NULL;
      struct ArgusEncapsStruct *encaps = NULL;
      struct ArgusQueueStruct *queue;

      if ((queue = obj->qhdr.queue) != NULL) {
         if (ArgusRemoveFromQueue (queue, &obj->qhdr, ARGUS_LOCK)) {
            obj->qhdr.queue = NULL;
         } else 
            ArgusLog (LOG_ERR, "ArgusDeleteObject: race condition on queue %p\n", queue);
      }
 
      if (obj->htblbuf.htbl)
         ArgusRemoveHashEntry(&obj->htblbuf);

      if (obj->frag_capture)
         ArgusFreeFragmentCapture(obj);
      if (obj->locality)
         ArgusClearFlowLocality(obj);

      if ((net = (struct ArgusNetworkStruct *) obj->dsrs[ARGUS_FRAG_INDEX]) != NULL) {
         if (net->hdr.subtype == ARGUS_NETWORK_SUBTYPE_FRAG) {
            struct ArgusFragObject *frag = &net->net_union.frag;
            struct ArgusFragOffsetStruct *fragOffset = frag->offsets.nxt;

            while ((fragOffset = frag->offsets.nxt) != NULL) {
               frag->offsets.nxt = fragOffset->nxt;
               free(fragOffset);
            }
            net->hdr.type = 0;
         }
      }

      if ((encaps = (struct ArgusEncapsStruct *) obj->dsrs[ARGUS_ENCAPS_INDEX]) != NULL) {
         if (encaps->sbuf != NULL) {
            ArgusFree(encaps->sbuf);
            encaps->slen = 0;
         }
         if (encaps->dbuf != NULL) {
            ArgusFree(encaps->dbuf);
            encaps->dlen = 0;
         }
      }

      if (obj->dsrs[ARGUS_SRCUSERDATA_INDEX] != NULL) {
         ArgusFree(obj->dsrs[ARGUS_SRCUSERDATA_INDEX]);
         obj->dsrs[ARGUS_SRCUSERDATA_INDEX] = NULL;
      }

      if (obj->dsrs[ARGUS_DSTUSERDATA_INDEX] != NULL) {
         ArgusFree(obj->dsrs[ARGUS_DSTUSERDATA_INDEX]);
         obj->dsrs[ARGUS_DSTUSERDATA_INDEX] = NULL;
      }

      if (obj->frag.start != NULL) {
         struct ArgusFlowStruct *frag;

         while ((frag = (void *) ArgusPopQueue(&obj->frag, ARGUS_LOCK))) {
            ArgusSendFlowRecord(ArgusModel, frag, ARGUS_TIMEOUT);
            ArgusDeleteObject(frag);
         }
      }

      ArgusFree(obj);
      atomic_fetch_sub_explicit(&ArgusActiveFlows, 1, memory_order_relaxed);
      ArgusModel->ArgusTotalClosedFlows++;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (4, "ArgusDeleteObject (%p) returning\n", obj);
#endif
}


int
ArgusUpdateTime (struct ArgusModelerStruct *model)
{
   long long diff;
   int retn = 0;

   if (model->ArgusUpdateTimer.tv_sec == 0) 
      model->ArgusUpdateTimer = model->ArgusGlobalTime;

   if ((diff = ArgusTimeDiff(&model->ArgusUpdateTimer, &model->ArgusGlobalTime)) >= 0) {
      retn = 1;

#ifdef ARGUSDEBUG
#if defined(ARGUS_NANOSECONDS)
      ArgusDebug (8, "ArgusUpdateTime (%p) update %d.%09d global time %d.%09d returning %d\n",
                   model, model->ArgusUpdateTimer.tv_sec, model->ArgusUpdateTimer.tv_usec,
                   model->ArgusGlobalTime.tv_sec, model->ArgusGlobalTime.tv_usec, retn);
#else
      ArgusDebug (8, "ArgusUpdateTime (%p) update %d.%06d global time %d.%06d returning %d\n",
                   model, model->ArgusUpdateTimer.tv_sec, model->ArgusUpdateTimer.tv_usec,
                   model->ArgusGlobalTime.tv_sec, model->ArgusGlobalTime.tv_usec, retn);
#endif
#endif

      model->ArgusUpdateTimer = model->ArgusGlobalTime;
      model->ArgusUpdateTimer.tv_sec  += model->ArgusUpdateInterval.tv_sec;
      model->ArgusUpdateTimer.tv_usec += model->ArgusUpdateInterval.tv_usec;

#if defined(ARGUS_NANOSECONDS)
      if (model->ArgusUpdateTimer.tv_usec >= 1000000000) {
         model->ArgusUpdateTimer.tv_sec++; 
         model->ArgusUpdateTimer.tv_usec -= 1000000000;
         if (model->ArgusUpdateTimer.tv_usec >= 1000000000) {
            ArgusLog (LOG_ERR, "ArgusUpdateTime: usec still too big %d(using NANO)\n", model->ArgusUpdateTimer.tv_usec);
         }
      }
#else
      if (model->ArgusUpdateTimer.tv_usec >= 1000000) {
         model->ArgusUpdateTimer.tv_sec++; 
         model->ArgusUpdateTimer.tv_usec -= 1000000;
         if (model->ArgusUpdateTimer.tv_usec >= 1000000) {
            ArgusLog (LOG_ERR, "ArgusUpdateTime: usec still too big %ld(using MICRO)\n", (long)model->ArgusUpdateTimer.tv_usec);
         }
      }
#endif

   } else {

#ifdef ARGUSDEBUG
#if defined(ARGUS_NANOSECONDS)
      ArgusDebug (8, "ArgusUpdateTime (%p) update %d.%09d global time %d.%09d returning %d\n",
                   model, model->ArgusUpdateTimer.tv_sec, model->ArgusUpdateTimer.tv_usec,
                   model->ArgusGlobalTime.tv_sec, model->ArgusGlobalTime.tv_usec, retn);
#else
      ArgusDebug (8, "ArgusUpdateTime (%p) update %d.%06d global time %d.%06d returning %d\n",
                   model, model->ArgusUpdateTimer.tv_sec, model->ArgusUpdateTimer.tv_usec,
                   model->ArgusGlobalTime.tv_sec, model->ArgusGlobalTime.tv_usec, retn);
#endif
#endif
   }

#ifdef ARGUSDEBUG
   if (retn > 0) {
   } else
      ArgusDebug (8, "ArgusUpdateTime (%p) not time\n", model);
#endif

   return (retn);
}

struct ArgusHashStats {
   int n, max;
};

struct ArgusHashTable *ArgusNewHashTable (size_t, int);
struct ArgusHashStats *ArgusHashTableStats = NULL;
int ArgusHashTableMax = 0;
void ArgusEmptyHashTable (struct ArgusHashTable *);
void ArgusDeleteHashTable (struct ArgusHashTable *);

struct ArgusHashTable *
ArgusNewHashTable (size_t size, int status)
{
   struct ArgusHashTable *retn = NULL;

   /* ArgusCalloc computes the total byte count in an int. */
   if (size == 0 || size > INT_MAX / sizeof(*retn->array))
      ArgusLog(LOG_ERR, "ArgusNewHashTable: unsupported bucket count %zu", size);

   if ((retn = (struct ArgusHashTable *) ArgusCalloc (1, sizeof(*retn))) == NULL)
      ArgusLog (LOG_ERR, "ArgusNewHashTable: ArgusCalloc(1, %zu) error %s\n", sizeof(*retn), strerror(errno));

   /* Let calloc supply zero pages on demand. Writing every bucket here
    * commits 128 MiB per default table on LP64, even for idle exporters. */
   if ((retn->array = ArgusCalloc(size, sizeof(*retn->array))) == NULL)
      ArgusLog(LOG_ERR, "ArgusNewHashTable: cannot allocate %zu buckets: %s", size, strerror(errno));

   retn->size = size;
#if defined(ARGUS_HASH_DEBUG)
   if ((retn->status = status) == ARGUSHASHTABLETRACK) {
      if (ArgusHashTableStats == NULL) {
         if ((ArgusHashTableStats = (struct ArgusHashStats *) ArgusCalloc (size, sizeof(struct ArgusHashStats))) == NULL)
            ArgusLog (LOG_ERR, "ArgusHashTableStats: ArgusCalloc(%d, %d) error %s\n",
                   size, sizeof(struct ArgusStatsObject), strerror(errno));
      }
   }
#endif
#if defined(ARGUS_THREADS)
   pthread_mutex_init(&retn->lock, NULL);
#endif

#ifdef ARGUSDEBUG
   ArgusDebug (4, "ArgusNewHashTable (%d) returning %p\n", size, retn);
#endif

   return (retn);
}

void
ArgusDeleteHashTable (struct ArgusHashTable *htbl)
{

   if (htbl != NULL) {
      ArgusEmptyHashTable (htbl);

      if (htbl->array != NULL)
         ArgusFree(htbl->array);

      ArgusFree(htbl);
   }

#ifdef ARGUSDEBUG
   ArgusDebug (4, "ArgusDeleteHashTable (%p)\n", htbl);
#endif
}

void
ArgusEmptyHashTable (struct ArgusHashTable *htbl)
{
   struct ArgusHashTableHeader *htblhdr = NULL, *tmp;
   int i, count = 0, bins = 0;
 
#if defined(ARGUS_THREADS)
   pthread_mutex_lock(&htbl->lock);
#endif
   for (i = 0; i < htbl->size; i++) {
      if ((htblhdr = htbl->array[i]) != NULL) {
         htblhdr->prv->nxt = NULL;
         while ((tmp = htblhdr) != NULL) {
            htblhdr = htblhdr->nxt;
            ArgusFree (tmp);
            htbl->items--;
            count++;
         }
         htbl->array[i] = NULL;
         htbl->bins--;
         bins++;
      }
   }


#if defined(ARGUS_THREADS)
   pthread_mutex_unlock(&htbl->lock);
#endif
 
#ifdef ARGUSDEBUG
   ArgusDebug (6, "ArgusEmptyHashTable (%p) cleared %d bins %d items\n", htbl, bins, count);
#endif
}


void
ArgusInitFlowHash(struct ArgusModelerStruct *model, const uint64_t secret[4])
{
   model->ArgusFlowHashInit = ArgusSipInit(secret[0], secret[1]);
#ifdef ARGUS_AES_HASH
   model->ArgusUseAesHash = ArgusCpuHasAes();
   if (model->ArgusUseAesHash)
      ArgusAesExpand(model->ArgusAesRoundKeys, &secret[2]);
#else
   model->ArgusUseAesHash = 0;
#endif
}

static inline uint64_t
ArgusRotateLeft(uint64_t value, unsigned int shift)
{
   return (value << shift) | (value >> (64 - shift));
}

static inline void
ArgusSipRound(struct ArgusSipState *s)
{
   s->v0 += s->v1;
   s->v1 = ArgusRotateLeft(s->v1, 13) ^ s->v0;
   s->v0 = ArgusRotateLeft(s->v0, 32);
   s->v2 += s->v3;
   s->v3 = ArgusRotateLeft(s->v3, 16) ^ s->v2;
   s->v0 += s->v3;
   s->v3 = ArgusRotateLeft(s->v3, 21) ^ s->v0;
   s->v2 += s->v1;
   s->v1 = ArgusRotateLeft(s->v1, 17) ^ s->v2;
   s->v2 = ArgusRotateLeft(s->v2, 32);
}

static inline void
ArgusSipCompress(struct ArgusSipState *s, uint64_t block)
{
   s->v3 ^= block;
   ArgusSipRound(s);
   ArgusSipRound(s);
   s->v0 ^= block;
}

/* SipHash-2-4 over the same ordered 32-bit words compared by ArgusFindFlow.
 * Pack pairs explicitly, so no 64-bit alignment or host byte order is required. */
static uint64_t
ArgusSipHash24(struct ArgusSipState s, const unsigned int *words, unsigned int count)
{
   uint64_t tail = (uint64_t)(count * sizeof(*words)) << 56;
   unsigned int i;

   for (i = 0; i + 1 < count; i += 2)
      ArgusSipCompress(&s, words[i] | ((uint64_t)words[i + 1] << 32));
   if (i < count)
      tail |= words[i];
   ArgusSipCompress(&s, tail);
   s.v2 ^= 0xff;
   for (i = 0; i < 4; i++)
      ArgusSipRound(&s);
   return s.v0 ^ s.v1 ^ s.v2 ^ s.v3;
}

static inline void
ArgusSetTableHash(struct ArgusModelerStruct *model, struct ArgusHashStruct *key, unsigned int len)
{
   key->len = len;
#ifdef ARGUS_AES_HASH
   if (len == 4 && model->ArgusUseAesHash)
      key->table_hash = ArgusAesHash16(model->ArgusAesRoundKeys, key->key);
   else
#endif
      key->table_hash = ArgusSipHash24(model->ArgusFlowHashInit, key->key, len);
   /* Scale uniform 32-bit hash bits to [0, size) without an integer divide. */
   unsigned int buckets = model->ArgusHashTable ? model->ArgusHashTable->size : model->ArgusHashTableSize;
   key->bucket = ((uint64_t)(uint32_t)key->table_hash * buckets) >> 32;
}

int
ArgusCreateFlowKey (struct ArgusModelerStruct *model, struct ArgusSystemFlow *flow, struct ArgusHashStruct *hstruct)
{
   unsigned int *key = hstruct->key;
   int len = flow->hdr.argus_dsrvl8.len - 1;
   unsigned int family = flow->hdr.argus_dsrvl8.qual & (ARGUS_FRAGMENT | 0x1f);
   int ipv6_fragment = len == 10 && family == (ARGUS_FRAGMENT | ARGUS_TYPE_IPV6);
   int ipv4_fragment = len == 4 && family == (ARGUS_FRAGMENT | ARGUS_TYPE_IPV4);

   /* No VLAN/MPLS/MAC suffix or padding for a classic IPv4 or IPv6 tuple. */
   if (model->ArgusFlowKey == ARGUS_FLOW_KEY_CLASSIC5TUPLE) {
      if (len == 4 && !ipv4_fragment) {
         memcpy(key, &flow->flow_un, 4 * sizeof(*key));
         ArgusSetTableHash(model, hstruct, 4);
         return 0;
      }
      if (len == 10 && !ipv6_fragment) {
         memcpy(key, &flow->flow_un, 10 * sizeof(*key));
         ArgusSetTableHash(model, hstruct, 10);
         return 0;
      }
   }

   memset (hstruct, 0, sizeof(*hstruct));

   if (len > 0) {
      memcpy(key, &flow->flow_un, len * sizeof(*key));
      key += len;
      hstruct->len = len;
      if (ipv4_fragment) {
         /* IPv4 IDs are assigned by the sender. Opposite directions of
          * one parent can have the same ID at the same time. */
         if (flow->hdr.argus_dsrvl8.qual & ARGUS_DIRECTION) {
            hstruct->key[0] = flow->frag_flow.ip_dst;
            hstruct->key[1] = flow->frag_flow.ip_src;
         }
         /* Distinguish a fragment key from a four-word transport tuple.
          * A zero word and swapping addresses leave the exported XOR hash alone. */
         *key++ = 0;
         hstruct->len++;
      } else if (ipv6_fragment) {
         if (flow->hdr.argus_dsrvl8.qual & ARGUS_DIRECTION) {
            memcpy(hstruct->key, flow->fragv6_flow.ip_dst, 16);
            memcpy(hstruct->key + 4, flow->fragv6_flow.ip_src, 16);
         }
         *key++ = 0;
         hstruct->len++;
      }

      if (model->ArgusFlowKey & ARGUS_FLOW_KEY_VLAN) {
         *key++ = model->ArgusThisPacket8021QEncaps & 0x0FFF;
         hstruct->len++;
      }
   
      if (model->ArgusFlowKey & (ARGUS_FLOW_KEY_LOCAL_MPLS | ARGUS_FLOW_KEY_COMPLETE_MPLS)) {
         *key++ = model->ArgusThisMplsLabel;
         hstruct->len++;
      }

      if (model->ArgusFlowKey & (ARGUS_FLOW_KEY_LAYER_2 | ARGUS_FLOW_KEY_LAYER_2_MATRIX)) {
         struct ether_header *ep = model->ArgusThisEpHdr;
         if (ep) {
            int klen = (sizeof(*ep) + (sizeof(*key) - 1)) / sizeof(*key);
            if (model->state & ARGUS_DIRECTION) {
#ifndef ETH_ALEN
#define ETH_ALEN   6
#endif
               char *kptr = (char *) key;
               bcopy ((char *)&ep->ether_shost, kptr, ETH_ALEN); kptr += ETH_ALEN;
               bcopy ((char *)&ep->ether_dhost, kptr, ETH_ALEN); kptr += ETH_ALEN;
               bcopy ((char *)&ep->ether_type,  kptr, sizeof(ep->ether_type));

            } else
               bcopy (ep, key, sizeof(*ep));

            key += klen;
            hstruct->len += klen;
         }
      }

      ArgusSetTableHash(model, hstruct, hstruct->len);
   }

   return 0;
}

static inline int
ArgusSameFlowKey(const struct ArgusHashStruct *a, const struct ArgusHashStruct *b)
{
   if (a->table_hash != b->table_hash || a->len != b->len)
      return 0;
   if (a->len == 4)
      return memcmp(a->key, b->key, 4 * sizeof(*a->key)) == 0;
   return memcmp(a->key, b->key, a->len * sizeof(*a->key)) == 0;
}

struct ArgusFlowStruct *
ArgusFindFlow (struct ArgusModelerStruct *model, struct ArgusHashStruct *hstruct)
{
   struct ArgusFlowStruct *retn = NULL;
   struct ArgusHashTableHeader *hashEntry = NULL, *target, *head;
   struct ArgusHashTable *table = model->ArgusHashTable;

   if (table && hstruct) {
      if ((target = table->array[hstruct->bucket]) != NULL) {
         head = target;

         do {
            if (ArgusSameFlowKey(&target->hstruct, hstruct)) {
               hashEntry = target;
               break;
            }

            target = target->nxt;

         } while (target && (target != head));
    
         if (hashEntry != NULL) {
            if (hashEntry != head)
               table->array[hstruct->bucket] = hashEntry;
            retn = hashEntry->object;
         }
      }
   }
 
#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusFindFlow () returning %p\n", retn);
#endif
  
   return (retn);
}


struct ArgusHashTableHeader *
ArgusAddHashEntry (struct ArgusHashTable *table, struct ArgusFlowStruct *flow, struct ArgusHashStruct *hstruct)
{
   struct ArgusHashTableHeader *retn = NULL, *start = NULL;

   if (table != NULL) {
      unsigned int ind = hstruct->bucket;

      retn = &flow->htblbuf;
      if (hstruct->len == 4)
         memcpy(&retn->hstruct, hstruct, offsetof(struct ArgusHashStruct, key) + 4 * sizeof(*hstruct->key));
      else
         memcpy(&retn->hstruct, hstruct, offsetof(struct ArgusHashStruct, key) + hstruct->len * sizeof(*hstruct->key));
      retn->object = flow;

      if ((start = table->array[ind]) != NULL) {
         retn->nxt = start;
         retn->prv = start->prv;
         retn->prv->nxt = retn;
         retn->nxt->prv = retn;
      } else {
         retn->prv = retn;
         retn->nxt = retn;
         table->bins++;
      }
      table->items++;

      table->array[ind] = retn;
      retn->htbl = table;
#if defined(ARGUS_HASH_DEBUG)
      if (table->status & ARGUSHASHTABLETRACK) {
         ArgusHashTableStats[ind].n++;
         if (ArgusHashTableStats[ind].max < ArgusHashTableStats[ind].n)
            ArgusHashTableStats[ind].max = ArgusHashTableStats[ind].n;

         if (ArgusHashTableMax < ArgusHashTableStats[ind].n)
            ArgusHashTableMax = ArgusHashTableStats[ind].n;
      }
#endif
   }

#ifdef ARGUSDEBUG
   ArgusDebug (6, "ArgusAddHashEntry (%p) returning %p\n", flow, retn);
#endif

   return (retn);
}

 
void
ArgusRemoveHashEntry (struct ArgusHashTableHeader *htblhdr)
{
   if (htblhdr != NULL) {
      struct ArgusHashTable *table = htblhdr->htbl;

      if (table != NULL) {
         unsigned int ind = htblhdr->hstruct.bucket;

         htblhdr->prv->nxt = htblhdr->nxt;
         htblhdr->nxt->prv = htblhdr->prv;

         if (htblhdr == table->array[ind]) {
            if (htblhdr == htblhdr->nxt) {
               table->array[ind] = NULL;
               table->bins--;
            } else
               table->array[ind] = htblhdr->nxt;
         }

         table->items--;
         htblhdr->htbl = NULL;

#if defined(ARGUS_HASH_DEBUG)
         if (table->status & ARGUSHASHTABLETRACK)
            ArgusHashTableStats[ind].n--;
#endif
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (6, "ArgusRemoveHashEntry (%p) returning\n", htblhdr);
#endif
}


void ArgusZeroRecord (struct ArgusFlowStruct *);

void
ArgusZeroRecord (struct ArgusFlowStruct *flow)
{
   int i;

   flow->status &= ~ARGUS_RECORD_WRITTEN;
   flow->status &= ~0xF0;
   if (flow->locality)
      ArgusClearFlowLocality(flow);

   for (i = 0; i < ARGUSMAXDSRTYPE; i++) {
      if (flow->dsrs[i] != NULL) {
         switch (i) {
            default:
               flow->dsrs[i] = NULL;
               flow->dsrindex &= ~(1U << i);
               break;

            case ARGUS_FLOW_INDEX: {
               struct ArgusFlow *tflow = (struct ArgusFlow *)flow->dsrs[i];
               if (flow->canon.net.hdr.subtype != ARGUS_NETWORK_SUBTYPE_FRAG)
                  tflow->hdr.argus_dsrvl8.qual &= ~ARGUS_FRAGMENT;
               break;
            }

            case ARGUS_TRANSPORT_INDEX:
            case ARGUS_CONTEXT_INDEX:
               break;

            case ARGUS_MAC_INDEX: {
               struct ArgusMacStruct *mac = (struct ArgusMacStruct *)flow->dsrs[i];

               /* The MAC prefix remains sticky as before.  PRP status and
                * LAN packet totals are report-window values. */
               if ((mac->hdr.type == ARGUS_MAC_DSR) &&
                   (mac->hdr.subtype == ARGUS_MAC_DSR_V2)) {
                  bzero(&mac->src_prp, sizeof(mac->src_prp));
                  bzero(&mac->dst_prp, sizeof(mac->dst_prp));
                  mac->hdr.subtype = ARGUS_MAC_DSR_BASE;
                  mac->hdr.argus_dsrvl8.len = ARGUS_MAC_DSR_BASE_LEN;
                  mac->hdr.argus_dsrvl8.qual &= ~(ARGUS_MAC_SRC_PRP | ARGUS_MAC_DST_PRP);
               }
               break;
            }

            case ARGUS_JITTER_INDEX: {
               struct ArgusJitterStruct *jit = (void *)flow->dsrs[i];
               bzero ((char *)&jit->src, sizeof(struct ArgusJitterObject));
               bzero ((char *)&jit->dst, sizeof(struct ArgusJitterObject));
               jit->src.act.minval  = -1.0;
               jit->src.idle.minval = -1.0;
               jit->dst.act.minval  = -1.0;
               jit->dst.idle.minval = -1.0;
               break;
            }

            case ARGUS_IPATTR_INDEX: {
               struct ArgusIPAttrStruct *attr = (void *)flow->dsrs[i];
               attr->hdr.argus_dsrvl8.qual &= ~(ARGUS_IPATTR_SRC_FRAGMENTS | ARGUS_IPATTR_DST_FRAGMENTS |
                                                ARGUS_IPATTR_FRAG_OVERLAP | ARGUS_IPATTR_FRAG_INVALID);
               attr->invalid_fragment = 0;
               attr->src.status = 0; attr->src.options = 0;
               attr->dst.status = 0; attr->dst.options = 0;
               break;
            }

            case ARGUS_TIME_INDEX: {
               struct ArgusTimeObject *tim = (void *)flow->dsrs[i];
               bzero(&tim->src, sizeof(*tim) - 4);
               break;
            }

            case ARGUS_METRIC_INDEX: {
               struct ArgusMetricStruct *metric = (void *) flow->dsrs[i];
               bzero((&metric->hdr + 1), sizeof(*metric) - 4);
               break;
            }

            case ARGUS_NETWORK_INDEX: {
               struct ArgusNetworkStruct *net = NULL;
               if ((net = (struct ArgusNetworkStruct *) flow->dsrs[ARGUS_NETWORK_INDEX]) != NULL) {

                  switch (net->hdr.type) {
                     case ARGUS_NETWORK_DSR: {
                        switch (net->hdr.subtype) {
                            case ARGUS_NETWORK_SUBTYPE_FRAG: {
                               struct ArgusFragObject *frag = &net->net_union.frag;
                               /* Reports consume interval counters, not datagram coverage. */
                               frag->fragnum = frag->totbytes = frag->maxfraglen = 0;
                               break;
                            }

                            case ARGUS_NETWORK_SUBTYPE_PRP:
                               /* Supervision claims are bounded report-window
                                * observations.  Drop the DSR entirely so a
                                * later non-PRP packet sharing an outer L2 key
                                * cannot inherit stale supervision metadata. */
                               bzero(&net->net_union.prp,
                                     sizeof(net->net_union.prp));
                               flow->dsrs[i] = NULL;
                               flow->dsrindex &= ~(1U << i);
                               break;

                            case ARGUS_TCP_INIT:
                           case ARGUS_TCP_STATUS:
                           case ARGUS_TCP_PERF: {
                              struct ArgusTCPObject *tcp = &net->net_union.tcp;
                              unsigned int statusMask = ~(ARGUS_PORT_REUSE|ARGUS_RESET|ARGUS_PKTS_RETRANS|ARGUS_WINDOW_SHUT|ARGUS_OUTOFORDER|ARGUS_ECN_CONGESTED);
                              tcp->src.status &= statusMask;
                              tcp->dst.status &= statusMask;
                              tcp->status     &= statusMask;
                              tcp->src.retrans  = 0;
                              tcp->dst.retrans  = 0;
                              tcp->src.flags    = 0;
                              tcp->dst.flags    = 0;
                              tcp->src.bytes    = 0;
                              tcp->dst.bytes    = 0;
                              tcp->src.winbytes = 0;
                              tcp->dst.winbytes = 0;
                              tcp->src.ackbytes = 0;
                              tcp->dst.ackbytes = 0;
                              tcp->src.seqbase  = tcp->src.seq;
                              tcp->dst.seqbase  = tcp->dst.seq;
                              break;
                           }

                           case ARGUS_RTP_FLOW: {
                              struct ArgusRTPObject *rtp = &net->net_union.rtp;
                              rtp->sdrop = 0;
                              rtp->ddrop = 0;
                              break;
                           }

                           case ARGUS_ESP_DSR: {
                              struct ArgusESPObject *esp = &net->net_union.esp;
                              esp->status  = 0;
                              esp->lostseq = 0;
                              break;
                           }
                        }
                        break;
                     }
                  }

                  net->hdr.argus_dsrvl8.qual = 0;
               }
               break;
            }

            case ARGUS_SRCUSERDATA_INDEX:
            case ARGUS_DSTUSERDATA_INDEX: {
               struct ArgusDataStruct *user = (struct ArgusDataStruct *) flow->dsrs[i];
               user->count = 0;
               memset (user->array, 0, user->size);
               break;
            }

         }
      }
   }

   memset(&flow->stime.act,  0, sizeof(flow->stime.act));
   memset(&flow->stime.idle, 0, sizeof(flow->stime.idle));
   memset(&flow->dtime.act,  0, sizeof(flow->dtime.act));
   memset(&flow->dtime.idle, 0, sizeof(flow->dtime.idle));

   flow->stime.act.minval  = FLT_MAX;
   flow->stime.idle.minval = FLT_MAX;
   flow->dtime.act.minval  = FLT_MAX;
   flow->dtime.idle.minval = FLT_MAX;

   flow->sipid = 0;
   flow->dipid = 0;
   flow->skey.n_strokes = 0;

#ifdef ARGUSDEBUG
   ArgusDebug (8, "ArgusZeroRecord (%p) returning\n", flow);
#endif
}

/*
struct ArgusSocketStruct {
   struct ArgusListStruct *ArgusSocketList;
   int fd, status, cnt, expectedSize, errornum;
   int ArgusLastRecord, ArgusReadState;
   struct timeval lastwrite;
   struct ArgusRecordStruct *rec;
   int length, writen;
   struct sockaddr sock;
   char *filename;
   void *obj;
   unsigned char *ptr, buf[ARGUS_MAXRECORD];
};
*/

struct ArgusSocketStruct *
ArgusNewSocket (int fd)
{
   struct ArgusSocketStruct *retn = NULL;
   int flags;

   if ((retn = ((struct ArgusSocketStruct *) ArgusCalloc (1, sizeof (struct ArgusSocketStruct)))) != NULL) {
      if ((retn->ArgusSocketList = ArgusNewList()) != NULL) {
         retn->fd = fd;
         flags = fcntl (fd, F_GETFL, 0);
         flags |= O_NONBLOCK;
         fcntl (fd, F_SETFL, flags);
      } else 
         ArgusLog(LOG_ERR, "ArgusNewSocket: ArgusNewList failed %s", strerror(errno));
   } else
      ArgusLog(LOG_ERR, "ArgusNewSocket: ArgusCalloc failed %s", strerror(errno));

#ifdef ARGUSDEBUG
   ArgusDebug (2, "ArgusNewSocket (%d) returning %p\n", fd, retn);
#endif

   return (retn);
}

/* Preserve record boundaries across short file writes. */
int
ArgusWriteFile(struct ArgusOutputStruct *output, struct ArgusSocketStruct *sock,
               const unsigned char *data, size_t length)
{
   size_t offset = 0;
   while (offset < length) {
      ssize_t n = write(sock->fd, data + offset, length - offset);
      if (n < 0 && errno == EINTR)
         continue;
      if (n <= 0) {
         output->ArgusFileError = 1;
         ArgusLog(LOG_WARNING, "ArgusWriteFile: write to %s failed: %s",
                  sock->filename ? sock->filename : "stdout", n ? strerror(errno) : "short write");
         return -1;
      }
      offset += n;
   }
   return length;
}

static int
ArgusFlushFile(struct ArgusOutputStruct *output, struct ArgusSocketStruct *sock)
{
   size_t length = sock->fileBytes;
   sock->fileBytes = 0;
   return ArgusWriteFile(output, sock, sock->fileBatch, length);
}

void
ArgusDeleteSocket (struct ArgusOutputStruct *output, struct ArgusClientData *client)
{
   struct ArgusSocketStruct *asock = client->sock;

   free(client->ArgusNFFcode.bf_insns);
   client->ArgusNFFcode = (struct nff_program){0};
   client->ArgusFilterInitialized = 0;

   if (asock != NULL) {
      struct ArgusListStruct *list = asock->ArgusSocketList;

      if (asock->fileBatch) {
         ArgusFlushFile(output, asock);
         ArgusFree(asock->fileBatch);
         asock->fileBatch = NULL;
      }

      /* The partially written record lives outside the queue. Give a pipe
       * reader a chance to catch up at EOF without spinning on EAGAIN. */
      while (asock->fd != -1 && asock->rec) {
         unsigned int queued = list->count;
         int written = asock->writen;
         if (ArgusWriteOutSocket(output, client) < 0)
            break;
         if (asock->rec && queued == list->count && written == asock->writen) {
            struct pollfd pfd = { asock->fd, POLLOUT, 0 };
            /* Never wait on a network client during disconnect. */
            if (!asock->filename || client->host || !output || !output->ArgusSrc ||
                !output->ArgusSrc->ArgusReadingOffLine)
               break;
            if (poll(&pfd, 1, 1000) <= 0 || !(pfd.revents & POLLOUT))
               break;
         }
      }
      if (asock->rec) {
         if (asock->filename && !client->host)
            output->ArgusFileError = 1;
         ArgusLog(LOG_WARNING, "ArgusDeleteSocket: %u unwritten records at close", list->count + 1);
         ArgusFreeListRecord(asock->rec);
         asock->rec = NULL;
      }

#ifdef ARGUSDEBUG
      if (!(ArgusListEmpty (list)))
         ArgusDebug(2, "ArgusDeleteSocket: list not empty");
#endif
      ArgusDeleteList(asock->ArgusSocketList, ARGUS_OUTPUT_LIST);

      if (asock->fd != -1 && close(asock->fd) < 0 && asock->filename && !client->host) {
         output->ArgusFileError = 1;
         ArgusLog(LOG_WARNING, "ArgusDeleteSocket: close %s: %s", asock->filename, strerror(errno));
      }
      asock->fd = -1;

      if (asock->filename) {
         free(asock->filename);
         asock->filename = NULL;
      }

      ArgusFree (asock);
      client->sock = NULL;
      client->fd = -1;
   }
#ifdef ARGUS_SASL
   ArgusEndAuthentication(client);
   if (client->sasl_conn != NULL)
      sasl_dispose(&client->sasl_conn);
#endif

#ifdef ARGUSDEBUG
   ArgusDebug (2, "ArgusDeleteSocket (%p) returning\n", asock);
#endif
}


void
ArgusSetChroot(char *dir)
{
   if (chdir(dir) < 0)
      ArgusLog(LOG_ERR, "ArgusSetChroot: failed to chdir to \"%s\": %s", dir, strerror(errno));

   if (chroot(dir) < 0)
      ArgusLog(LOG_ERR, "ArgusSetChroot: failed to chroot to \"%s\": %s", dir, strerror(errno));

   if (chdir("/") < 0)
      ArgusLog(LOG_ERR, "ArgusSetChroot: failed to chdir to \"/\" after chroot: %s", dir, strerror(errno));

#ifdef ARGUSDEBUG
   ArgusDebug (2, "ArgusSetChroot (%s) returning\n", dir);
#endif
}


#include <sys/stat.h>
#include <fcntl.h>

#define ARGUS_MAXERROR		200000
#define ARGUS_MAXWRITENUM	100000

int ArgusMaxListLength = 1000000;
int ArgusCloseFile = 0;


extern struct ArgusRecord *ArgusGenerateInitialMar (struct ArgusOutputStruct *);

/* Check each named destination on the output worker's clock, including
 * when another destination is stdout. Never rotate mid-record. */
static int
ArgusCheckOutputFile(struct ArgusOutputStruct *output, struct ArgusClientData *client)
{
   struct ArgusSocketStruct *sock = client->sock;
   struct stat current, path;
#if defined(HAVE_SOLARIS)
   struct statvfs space;
#else
   struct statfs space;
#endif
   if (client->host || !sock->filename || sock->lastwrite.tv_sec == output->ArgusGlobalTime.tv_sec ||
       !strcmp(sock->filename, "-"))
      return 0;
   sock->lastwrite = output->ArgusGlobalTime;
   if (sock->fileBytes && ArgusFlushFile(output, sock) < 0)
      return -1;
   if (fstat(sock->fd, &current) < 0)
      goto failed;
   if (!S_ISREG(current.st_mode))
      return 0;
   if (ArgusCloseFile || stat(sock->filename, &path) < 0 ||
       current.st_dev != path.st_dev || current.st_ino != path.st_ino) {
      int fd = open(sock->filename, O_WRONLY | O_APPEND | O_CREAT | O_NONBLOCK | O_NOFOLLOW, 0644);
      if (fd < 0)
         goto failed;
      if (close(sock->fd) < 0) {
         output->ArgusFileError = 1;
         ArgusLog(LOG_WARNING, "ArgusCheckOutputFile: close %s: %s", sock->filename, strerror(errno));
      }
      client->fd = sock->fd = fd;
      if (fstat(fd, &current) < 0)
         goto failed;
      if (!S_ISREG(current.st_mode) && sock->fileBatch) {
         ArgusFree(sock->fileBatch);
         sock->fileBatch = NULL;
      }
   }
#if defined(HAVE_SOLARIS)
   if (fstatvfs(sock->fd, &space) == 0 && space.f_bfree <= 100) {
#else
   if (fstatfs(sock->fd, &space) == 0 && space.f_bfree <= 100) {
#endif
      errno = ENOSPC;
      goto failed;
   }
   if (current.st_size == 0) {
      struct ArgusRecord *initial = ArgusGenerateInitialMar(output);
      if (!initial)
         goto failed;
      int n = ArgusWriteFile(output, sock, (void *)initial, 4U * ntohs(initial->hdr.len));
      ArgusFree(initial);
      if (n < 0)
         return -1;
   }
   return 0;
failed:
   output->ArgusFileError = 1;
   ArgusLog(LOG_WARNING, "ArgusCheckOutputFile: %s: %s", sock->filename, strerror(errno));
   return -1;
}

#ifdef ARGUS_SASL
/* sasl_encode also handles authenticated sessions without a security layer;
 * in that case it can return the input buffer itself. */
static int
ArgusEncodeClientRecord(struct ArgusClientData *client, unsigned int length)
{
   struct ArgusSocketStruct *sock = client->sock;
   const char *encoded;
   unsigned int size;

   if (length > sizeof(sock->buf) ||
       sasl_encode(client->sasl_conn, (const char *)sock->buf, length, &encoded, &size) != SASL_OK ||
       !encoded || size == 0 || size > sizeof(sock->buf)) {
      ArgusLog(LOG_WARNING, "Could not encode output client SASL record");
      sock->errornum = ARGUS_MAXERROR;
      return -1;
   }
   memmove(sock->buf, encoded, size);
   return size;
}
#endif

int
ArgusWriteSocket (struct ArgusOutputStruct *output, struct ArgusClientData *client, struct ArgusRecordStruct *rec)
{
   struct ArgusSocketStruct *asock = client->sock;
   struct ArgusListStruct *list = asock->ArgusSocketList;
   int retn = 0;

      if (ArgusListEmpty (list) && (asock->rec == NULL)) {
#ifdef ARGUSDEBUG
         if (asock->writen || asock->length)
            ArgusDebug (6, "ArgusWriteSocket: asock stats error %d %d\n", asock->writen, asock->length);
#endif
         if (ArgusCheckOutputFile(output, client) < 0)
            return -1;

         if (asock->fd != -1) {
            if (ArgusGenerateRecord (output->ArgusModel, rec, 0, (struct ArgusRecord *)&asock->buf)) {
               int cnt = ((struct ArgusRecord *)&asock->buf)->hdr.len * 4;
#if defined(_LITTLE_ENDIAN)
               ArgusHtoN((struct ArgusRecord *)&asock->buf);
#endif
#ifdef ARGUS_SASL
               if (client->sasl_conn && (cnt = ArgusEncodeClientRecord(client, cnt)) < 0)
                  return -1;
#endif
               if (asock->fileBatch) {
                  /* Never wait for another packet to finish the current list.
                   * Management, event and oversized records go out directly. */
                  int batch = (rec->hdr.type & 0xf0) == ARGUS_FAR && cnt <= ARGUS_FILE_BATCH_BYTES;
                  if ((!batch || asock->fileBytes + cnt > ARGUS_FILE_BATCH_BYTES) &&
                      ArgusFlushFile(output, asock) < 0)
                     return -1;
                  if (!batch)
                     return ArgusWriteFile(output, asock, asock->buf, cnt);
                  memcpy(asock->fileBatch + asock->fileBytes, asock->buf, cnt);
                  asock->fileBytes += cnt;
                  if (ArgusListEmpty(output->ArgusOutputList) && ArgusFlushFile(output, asock) < 0)
                     return -1;
                  return cnt;
               }

#ifdef ARGUSDEBUG
               ArgusDebug (4, "ArgusWriteSocket: write record (%d, %p, %d)\n", asock->fd, &asock->buf, cnt);
#endif
               if (client->host != NULL) {
                  retn = sendto (asock->fd, &asock->buf, cnt, 0, client->host->ai_addr, client->host->ai_addrlen);
#ifdef ARGUSDEBUG
                  ArgusDebug (6, "ArgusWriteSocket: sendto (%d, %p, %d, ...) %d\n", asock->fd, &asock->buf, cnt, retn);
#endif
               } else {
                  retn = write (asock->fd, &asock->buf, cnt);
#ifdef ARGUSDEBUG
                  ArgusDebug (6, "ArgusWriteSocket: write (%d, %p, %d, ...) %d\n", asock->fd, &asock->buf, cnt, retn);
#endif
               }
               if (retn >= 0) {
                  asock->status |= ARGUS_WAS_FUNCTIONAL;
                  asock->errornum = 0;
                  if (retn != cnt) {
#ifdef ARGUSDEBUG
                     ArgusDebug (6, "ArgusWriteSocket: write returned %d, scheduled record\n", retn);
#endif
                     asock->writen = retn;
                     asock->length = cnt;
                     asock->rec = ArgusCopyRecordStruct(rec);
                     if (!asock->rec)
                        goto copy_failed;
                  } else {
                     asock->writen = 0;
                     asock->length = 0;
#ifdef ARGUSDEBUG
                     ArgusDebug (6, "ArgusWriteSocket: write successful %d\n", retn);
#endif
                  }

               } else {
                  int error = errno;
#ifdef ARGUSDEBUG
                  ArgusDebug (6, "ArgusWriteSocket: write returned %d, errno %d\n", retn, error);
#endif
                  if (error != EAGAIN && error != EWOULDBLOCK && error != EINTR) {
                     if (asock->filename && !client->host) {
                        output->ArgusFileError = 1;
                        ArgusLog(LOG_WARNING, "ArgusWriteSocket: %s: %s", asock->filename, strerror(error));
                     }
                     return -1;
                  }
                  asock->writen = 0;
                  asock->length = cnt;
                  asock->rec = ArgusCopyRecordStruct(rec);
                  if (!asock->rec)
                     goto copy_failed;
                  retn = 0;
               }

            } else {
#ifdef ARGUSDEBUG
               ArgusDebug (6, "ArgusWriteSocket: ArgusGenerateRecord returned zero\n");
#endif
            }
         }

      } else {
         /* A slow destination retains copies even after the shared batch drains. */
         if ((rec->hdr.type & 0xf0) == ARGUS_NETFLOW && output->ArgusModel &&
             list->count + (asock->rec != NULL) >= output->ArgusModel->ArgusCiscoQueueBytes / sizeof(*rec)) {
            ArgusLog(LOG_WARNING, "NetFlow output queue full, closing destination %s",
                     asock->filename ? asock->filename : "client");
            if (asock->filename && !client->host) output->ArgusFileError = 1;
            return -1;
         }
         if (list->count >= ArgusMaxListLength) {
            if (ArgusWriteOutSocket(output, client) < 0) {
               if (asock->errornum >= ARGUS_MAXERROR)
                  return -1;
#if defined(ARGUS_THREADS)
               pthread_mutex_lock(&list->lock);
#endif
               if (list->count >= ArgusMaxListLength) {
                  struct ArgusRecordStruct *trec;
                  int i;
#define ARGUS_MAX_TOSS_RECORD	64
                  ArgusLog (LOG_WARNING, "ArgusWriteSocket: ArgusWriteOutSocket tossing records\n");

                  for (i = 0; i < ARGUS_MAX_TOSS_RECORD; i++)
                     if ((trec = (struct ArgusRecordStruct *) ArgusPopFrontList(list, ARGUS_NOLOCK)) != NULL)
                        ArgusFreeListRecord(trec);
               }
#if defined(ARGUS_THREADS)
               pthread_mutex_unlock(&list->lock);
#endif
            }
         }

         if (asock->rec == NULL)
            asock->rec = (struct ArgusRecordStruct *) ArgusPopFrontList(list, ARGUS_LOCK);

#ifdef ARGUSDEBUG
         ArgusDebug (6, "ArgusWriteSocket (%p, %p, %p) schedule record\n", output, asock, rec);
#endif
         struct ArgusRecordStruct *copy = ArgusCopyRecordStruct(rec);
         if (!copy)
            goto copy_failed;
         ArgusPushBackList(list, (struct ArgusListRecord *)copy, ARGUS_LOCK);
         retn = 0;
      }

#ifdef ARGUSDEBUG
      ArgusDebug (6, "ArgusWriteSocket (%p, %p, %p) returning %d\n", output, asock, rec, retn);
#endif

   return (retn);
copy_failed:
   if (asock->filename && !client->host)
      output->ArgusFileError = 1;
   ArgusLog(LOG_WARNING, "ArgusWriteSocket: cannot queue record; closing output");
   return -1;
}



#define ARGUS_LISTREPORTLEN	50000
#define ARGUS_LISTREPORTTIME	30

int
ArgusWriteOutSocket (struct ArgusOutputStruct *output, struct ArgusClientData *client)
{
   struct ArgusSocketStruct *asock = client->sock;
   struct ArgusListStruct *list = NULL;
   struct ArgusRecordStruct *rec = NULL;
   int retn = 0, count = 1, len;
   unsigned char *ptr;

   if (asock->errornum >= ARGUS_MAXERROR)
      return -1;

   if ((list = asock->ArgusSocketList) != NULL) {
      if (asock->rec) {
         /* Include the current record, even when it is the last STOP MAR. */
         count = ArgusGetListCount(list) + 1;
         if (count > ARGUS_MAXWRITENUM)
            count = ARGUS_MAXWRITENUM;

#if defined(ARGUS_THREADS)
         pthread_mutex_lock(&list->lock);
#endif
         while ((asock->fd != -1 ) && count--) {
            if ((rec = asock->rec) != NULL) {
               ptr = (unsigned char *)&asock->buf;
               if (!asock->writen && ArgusCheckOutputFile(output, client) < 0) {
                  asock->errornum = ARGUS_MAXERROR;
                  retn = -1;
                  break;
               }
               
               if ((asock->writen < asock->length) && ( asock->writen >= 0)) {
                  len = asock->length - asock->writen;

                  if (client->host != NULL) {
                     retn = sendto (asock->fd, (unsigned char *)&ptr[asock->writen], len, 0, client->host->ai_addr, client->host->ai_addrlen);
#ifdef ARGUSDEBUG
                     ArgusDebug (3, "ArgusWriteSocket: sendto (%d, %p, %d, ...) %d\n", asock->fd, &asock->buf, len, retn);
#endif
                  } else {
                     retn = write(asock->fd, (unsigned char *)&ptr[asock->writen], len);
#ifdef ARGUSDEBUG
                     ArgusDebug (3, "ArgusWriteSocket: write (%d, %p, %d, ...) %d\n", asock->fd, &asock->buf, len, retn);
#endif
                  }

                  if (retn >= 0) {
                     asock->errornum = 0;
                     asock->writen += retn;

                  } else {
                     switch (errno) {
                        case ENOSPC: {
                           if (asock->filename != NULL) {
                              output->ArgusFileError = 1;
                              ArgusLog(LOG_WARNING, "ArgusWriteOutSocket: %s: out of space", asock->filename);
                              close(asock->fd);
                              asock->fd = -1;
                              asock->rec = NULL;
                              asock->writen = 0;
                              asock->length = 0;
                              ArgusFreeListRecord(rec);
                              while ((rec = (struct ArgusRecordStruct *) ArgusPopFrontList(list, ARGUS_NOLOCK)) != NULL)
                                 ArgusFreeListRecord(rec);
                           }
                           break;
                        }

                        case EAGAIN:
                        case EINTR: {
                           if (!(output->ArgusWriteStdOut) && (asock->filename == NULL)) {
                              if (asock->errornum++ < ARGUS_MAXERROR) {
                                 retn = 0;
                              } else {
                              }

                           } else {
                              retn = 0;
                           }
                           break;
                        }

                        case EPIPE:
                           break;

                        default:
                           if (asock->errornum++ == 0)
                              ArgusLog (LOG_WARNING, "ArgusWriteOutSocket: write() %s\n", strerror(errno));
                           break;
                     }
                  }
               }
               
               if (asock->rec == NULL)
                  break;
               if (asock->writen >= asock->length) {
                  gettimeofday(&list->outputTime, 0L);
                  ArgusFreeListRecord(rec);

#ifdef ARGUSDEBUG
                  ArgusDebug (6, "ArgusWriteOutSocket: rec %p complete, %d count\n", rec, count);
#endif
                  asock->rec = NULL;
                  asock->writen = 0;
                  asock->length = 0;

                  if ((rec = (struct ArgusRecordStruct *) ArgusPopFrontList(list, ARGUS_NOLOCK)) != NULL) {
                     if (ArgusGenerateRecord (output->ArgusModel, rec, 0, (struct ArgusRecord *)&asock->buf)) {
                        int cnt = ((struct ArgusRecord *)&asock->buf)->hdr.len * 4;
#if defined(_LITTLE_ENDIAN)
                        ArgusHtoN((struct ArgusRecord *)&asock->buf);
#endif
#ifdef ARGUS_SASL
                        if (client->sasl_conn && (cnt = ArgusEncodeClientRecord(client, cnt)) < 0) {
                           ArgusFreeListRecord(rec);
                           retn = -1;
                           break;
                        }
#endif
                        asock->writen = 0;
                        asock->length = cnt;
                        asock->rec = rec;
#ifdef ARGUSDEBUG
                        ArgusDebug (6, "ArgusWriteOutSocket: posted record %p", rec);
#endif

                     } else {
#ifdef ARGUSDEBUG
                        ArgusDebug (6, "ArgusWriteOutSocket: ArgusGenerateRecord error! deleting record");
#endif
                        ArgusFreeListRecord(rec);
                     }
                  } else {
#ifdef ARGUSDEBUG
                     ArgusDebug (3, "ArgusWriteOutSocket: list %p is now empty", list);
#endif
                  }

               } else {
#ifdef ARGUSDEBUG
                  ArgusDebug (6, "ArgusWriteOutSocket: still work to be done for %p, len %d writen %d", rec, asock->length, asock->writen);
#endif
                  break;
               }

            } else {
#ifdef ARGUSDEBUG
               ArgusDebug (6, "ArgusWriteOutSocket: nothing to be done for %p, len %d writen %d", rec, asock->length, asock->writen);
#endif
            }
         }

#if defined(ARGUS_THREADS)
         pthread_mutex_unlock(&list->lock);
#endif

#ifdef ARGUSDEBUG
         ArgusDebug (9, "ArgusWriteOutSocket(%p): queue empty\n", asock);
#endif
         
         if (asock->errornum >= ARGUS_MAXERROR) {
            ArgusLog (LOG_WARNING, "ArgusWriteOutSocket(%p) maximum errors exceeded %d\n", asock, asock->errornum);
            retn = -1;
         }

         if ((count = ArgusGetListCount(list)) > ArgusMaxListLength) {
            ArgusLog (LOG_WARNING, "ArgusWriteOutSocket(%p) max queue exceeded %d\n", asock, count);
            retn = -1;
         }

#ifdef ARGUSDEBUG
         if (list) {
            ArgusDebug (6, "ArgusWriteOutSocket (%p) %d records waiting. returning %d\n", asock, count, retn);
         } else {
            ArgusDebug (6, "ArgusWriteOutSocket (%p) no list.  returning %d\n", asock, count, retn);
         }
#endif
      }

   } else {
#ifdef ARGUSDEBUG
      ArgusDebug (6, "ArgusWriteOutSocket (%p, %p) no list returning %d\n", output, client, retn);
#endif
   }

#ifdef ARGUSDEBUG
   ArgusDebug (6, "ArgusWriteOutSocket (%p, %p) returning %d\n", output, client, retn);
#endif

   return retn;
}


#if !defined(ArgusAddrtoName)
#define ArgusAddrtoName
#endif

#include <sys/socket.h>
#include <signal.h>
#include <netdb.h>

#include <argus_namedb.h>

#ifdef ETHER_SERVICE
struct ether_addr;

#ifdef HAVE_ETHER_HOSTTON
/*
 * XXX - do we need any of this if <netinet/if_ether.h> doesn't declare
 * ether_hostton()?
 */
#ifdef HAVE_NETINET_IF_ETHER_H
struct mbuf;            /* Squelch compiler warnings on some platforms for */
struct rtentry;         /* declarations in <net/if.h> */
#include <net/if.h>     /* for "struct ifnet" in "struct arpcom" on Solaris */
#include <netinet/if_ether.h>
#endif /* HAVE_NETINET_IF_ETHER_H */
#ifdef NETINET_ETHER_H_DECLARES_ETHER_HOSTTON
#include <netinet/ether.h>
#endif /* NETINET_ETHER_H_DECLARES_ETHER_HOSTTON */
#endif /* HAVE_ETHER_HOSTTON */
#endif

/*
 * hash tables for whatever-to-name translations

#define HASHNAMESIZE 4096

struct h6namemem {
   struct in6_addr addr;
   char *name;
   struct h6namemem *nxt;
};

struct hnamemem {
   u_int addr;
   char *name;
   struct hnamemem *nxt;
};

struct h6namemem h6nametable[HASHNAMESIZE];
struct hnamemem  hnametable[HASHNAMESIZE];
struct hnamemem  tporttable[HASHNAMESIZE];
struct hnamemem  uporttable[HASHNAMESIZE];
struct hnamemem  eprototable[HASHNAMESIZE];
struct hnamemem  nnametable[HASHNAMESIZE];
struct hnamemem  llcsaptable[HASHNAMESIZE];

struct enamemem {
   u_short e_addr0;
   u_short e_addr1;
   u_short e_addr2;
   char *e_name;
   u_char *e_nsap; 
   struct enamemem *e_nxt;
};

struct enamemem enametable[HASHNAMESIZE];
struct enamemem nsaptable[HASHNAMESIZE];

struct protoidmem {
   u_int p_oui;
   arg_uint16 p_proto;
   char *p_name;
   struct protoidmem *p_nxt;
};

struct protoidmem protoidtable[HASHNAMESIZE];
 */

/*
 * A faster replacement for inet_ntoa().
 */
char *
intoa(u_int addr)
{
   char *cp;
   u_int byte;
   int n;
   static char buf[sizeof(".xxx.xxx.xxx.xxx")];
/*
   addr = htonl(addr);
*/
   cp = &buf[sizeof buf];
   *--cp = '\0';

   n = 4;
   do {
      byte = addr & 0xff;
      *--cp = byte % 10 + '0';
      byte /= 10;
      if (byte > 0) {
         *--cp = byte % 10 + '0';
         byte /= 10;
         if (byte > 0)
            *--cp = byte + '0';
      }
      *--cp = '.';
      addr >>= 8;
   } while (--n > 0);

   return cp + 1;
}

/*
 * Return a name for the IP address pointed to by ap.  This address
 * is assumed to be in network byte order.
 */
char *
ArgusGetName(struct ArgusParserStruct *parser, u_char *ap)
{
   static struct hnamemem *p;      /* static for longjmp() */
   u_int addr;

#if !defined(TCPDUMP_ALIGN)
   addr = *(const u_int *)ap;
#else
   /*
    * Deal with alignment.
    */
   switch ((int)ap & 3) {

   case 0:
      addr = *(u_int *)ap;
      break;

   case 2:
      addr = ((u_int)*(u_short *)ap << 16) |
         (u_int)*(u_short *)(ap + 2);
      break;

   default:
      addr = ((u_int)ap[3] << 24) |
         ((u_int)ap[2] << 16) |
         ((u_int)ap[1] << 8) |
         (u_int)ap[0];
      break;
   }
#endif
   p = &parser->hnametable[addr % (HASHNAMESIZE-1)];
   for (; p->nxt; p = p->nxt) {
      if (p->addr == addr)
         if (p->name != NULL)
            return (p->name);
   }
   p->addr = addr;
   p->nxt = (struct hnamemem *)calloc(1, sizeof (*p));

   return (intoa(addr));
}


#include <sys/socket.h>
#include <arpa/inet.h>

#if !defined(INET6_ADDRSTRLEN)
#define INET6_ADDRSTRLEN	46
#endif

#if !defined(AF_INET6)
#define AF_INET6		23
#endif

char *
ArgusGetV6Name(struct ArgusParserStruct *parser, u_char *ap)
{
   struct in6_addr addr;
   char ntop_buf[INET6_ADDRSTRLEN];
   struct h6namemem *p;      /* static for longjmp() */
   const char *cp;

   memcpy(&addr, ap, sizeof(addr));

   p = &parser->h6nametable[*(u_int16_t *)&addr.s6_addr[14] & (HASHNAMESIZE-1)];
   for (; p->nxt; p = p->nxt) {
      if (memcmp(&p->addr, &addr, sizeof(addr)) == 0)
         return (p->name);
   }
   p->addr = addr;
   p->nxt = (struct h6namemem *)calloc(1, sizeof (*p));

   if ((cp = inet_ntop(AF_INET6, (const void *) &addr, ntop_buf, sizeof(ntop_buf))) != NULL)
      p->name = strdup(cp);

   return (p->name);
}

struct timeval *
RaMinTime (struct timeval *s1, struct timeval *s2)
{
   struct timeval *retn = s2;
 
   if ((s1->tv_sec < s2->tv_sec) || ((s1->tv_sec == s2->tv_sec) && (s1->tv_usec < s2->tv_usec)))
      retn = s1;
 
   return (retn);
}
 
 
struct timeval *
RaMaxTime (struct timeval *s1, struct timeval *s2)
{
   struct timeval *retn = s2;
 
   if ((s1->tv_sec > s2->tv_sec) || ((s1->tv_sec == s2->tv_sec) && (s1->tv_usec > s2->tv_usec)))
      retn = s1;
 
   return (retn);
}


float
RaDeltaFloatTime (struct timeval *s1, struct timeval *s2)
{
   float retn = 0.0;

   if (s1 && s2) {
#if defined(ARGUS_NANOSECONDS)
      double v1 = (s1->tv_sec * 1.0) + (s1->tv_usec / 1000000000.0);
      double v2 = (s2->tv_sec * 1.0) + (s2->tv_usec / 1000000000.0);
#else
      double v1 = (s1->tv_sec * 1.0) + (s1->tv_usec / 1000000.0);
      double v2 = (s2->tv_sec * 1.0) + (s2->tv_usec / 1000000.0);
#endif

      retn = v1 - v2;
   }

   return (retn);
}

int
RaDiffTime (struct timeval *s1, struct timeval *s2, struct timeval *diff)
{
   int retn = 0;

   if (s1 && s2 && diff) {
      bzero ((char *)diff, sizeof(*diff));

#if defined(ARGUS_NANOSECONDS)
      double v1 = (s1->tv_sec * 1.0) + (s1->tv_usec / 1000000000.0);
      double v2 = (s2->tv_sec * 1.0) + (s2->tv_usec / 1000000000.0);
#else
      double v1 = (s1->tv_sec * 1.0) + (s1->tv_usec / 1000000.0);
      double v2 = (s2->tv_sec * 1.0) + (s2->tv_usec / 1000000.0);
#endif
      double f, i;

      v1 -= v2;

      f = modf(v1, &i);

      diff->tv_sec  = i;
#if defined(ARGUS_NANOSECONDS)
      diff->tv_usec = f * 1000000000;
#else
      diff->tv_usec = f * 1000000;
#endif

      retn = 1;
   }

   return (retn);
}


long long ArgusDiffTime (struct ArgusTime *, struct ArgusTime *, struct timeval *);

long long
ArgusDiffTime (struct ArgusTime *s1, struct ArgusTime *s2, struct timeval *diff)
{
   long long v1 = 0, v2 = 0;

   if (s1 && s2 && diff) {
#if defined(ARGUS_NANOSECONDS)
      v1 = (s1->tv_sec * 1000000000LL) + s1->tv_usec;
      v2 = (s2->tv_sec * 1000000000LL) + s2->tv_usec;
#else
      v1 = (s1->tv_sec * 1000000LL) + s1->tv_usec;
      v2 = (s2->tv_sec * 1000000LL) + s2->tv_usec;
#endif

      v1 -= v2;

#if defined(ARGUS_NANOSECONDS)
      diff->tv_sec  = v1 / 1000000000;
      diff->tv_usec = v1 % 1000000000;
#else
      diff->tv_sec  = v1 / 1000000;
      diff->tv_usec = v1 % 1000000;
#endif
   }

   return (v1);
}


float
RaGetFloatDuration (struct ArgusRecordStruct *argus)
{
   float retn = 0;
   int sec = 0, usec = 0;

   if (argus->hdr.type & ARGUS_MAR) {
      if ((argus->hdr.cause & 0xf0) == ARGUS_MAR_INTERFACE) return 0;
      struct ArgusRecord *rec = (struct ArgusRecord *) &argus->canon;

      sec  = rec->argus_mar.now.tv_sec  - rec->argus_mar.startime.tv_sec;
      usec = rec->argus_mar.now.tv_usec - rec->argus_mar.startime.tv_usec;

   } else {
      struct ArgusTimeObject *dtime = &argus->canon.time;
      struct timeval *stime = NULL, *ltime = NULL;
      struct timeval srctime, dsttime;
      unsigned int subtype = dtime->hdr.subtype & (ARGUS_TIME_SRC_START | ARGUS_TIME_DST_START |
                                                   ARGUS_TIME_SRC_END   | ARGUS_TIME_DST_END);
      if (subtype) {
         switch (subtype) {
            case ARGUS_TIME_SRC_START | ARGUS_TIME_DST_START |
                 ARGUS_TIME_SRC_END   | ARGUS_TIME_DST_END: {

               srctime.tv_sec  = dtime->src.start.tv_sec;
               srctime.tv_usec = dtime->src.start.tv_usec;
               dsttime.tv_sec  = dtime->dst.start.tv_sec;
               dsttime.tv_usec = dtime->dst.start.tv_usec;

               stime = RaMinTime(&srctime, &dsttime);

               srctime.tv_sec  = dtime->src.end.tv_sec;
               srctime.tv_usec = dtime->src.end.tv_usec;
               dsttime.tv_sec  = dtime->dst.end.tv_sec;
               dsttime.tv_usec = dtime->dst.end.tv_usec;

               ltime = RaMaxTime(&srctime, &dsttime);
               break;
            }

            case ARGUS_TIME_SRC_START:
            case ARGUS_TIME_SRC_START | ARGUS_TIME_SRC_END: {

               srctime.tv_sec  = dtime->src.start.tv_sec;
               srctime.tv_usec = dtime->src.start.tv_usec;
               dsttime.tv_sec  = dtime->src.end.tv_sec;
               dsttime.tv_usec = dtime->src.end.tv_usec;

               stime = &srctime;
               ltime = &dsttime;
               break;
            }

            case ARGUS_TIME_DST_START:
            case ARGUS_TIME_DST_START | ARGUS_TIME_DST_END: {
               srctime.tv_sec  = dtime->dst.start.tv_sec;
               srctime.tv_usec = dtime->dst.start.tv_usec;
               dsttime.tv_sec  = dtime->dst.end.tv_sec;
               dsttime.tv_usec = dtime->dst.end.tv_usec;

               stime = &srctime;
               ltime = &dsttime;
               break;
            }

            case ARGUS_TIME_SRC_START | ARGUS_TIME_DST_END: {
               srctime.tv_sec  = dtime->src.start.tv_sec;
               srctime.tv_usec = dtime->src.start.tv_usec;
               dsttime.tv_sec  = dtime->dst.end.tv_sec;
               dsttime.tv_usec = dtime->dst.end.tv_usec;

               stime = &srctime;
               ltime = &dsttime;
               break;
            }

            default:
               break;
         }

      } else {
         srctime.tv_sec  = dtime->src.start.tv_sec;
         srctime.tv_usec = dtime->src.start.tv_usec;
         dsttime.tv_sec  = dtime->src.end.tv_sec;
         dsttime.tv_usec = dtime->src.end.tv_usec;

         stime = &srctime;
         ltime = &dsttime;
      }


      if (stime && ltime) {
         sec  = ltime->tv_sec  - stime->tv_sec;
         usec = ltime->tv_usec - stime->tv_usec;
      }
   }

#if defined(ARGUS_NANOSECONDS)
   retn  = (sec * 1.0) + usec/1000000000.0;
#else
   retn  = (sec * 1.0) + usec/1000000.0;
#endif
   return (retn);
}


float
RaGetFloatSrcDuration (struct ArgusRecordStruct *argus)
{
   float retn = 0.0;
   int sec = 0, usec = 0;

   if (argus->hdr.type & ARGUS_MAR) {

   } else {
      struct ArgusTimeObject *dtime = &argus->canon.time;
      struct ArgusTime *stime = &dtime->src.start;
      struct ArgusTime *ltime = &dtime->src.end;

      sec  = ltime->tv_sec  - stime->tv_sec;
      usec = ltime->tv_usec - stime->tv_usec;
#if defined(ARGUS_NANOSECONDS)
      retn  = (sec * 1.0) + usec/1000000000.0;
#else
      retn  = (sec * 1.0) + usec/1000000.0;
#endif
   }

   return (retn);
}


float
RaGetFloatDstDuration (struct ArgusRecordStruct *argus)
{
   float retn = 0.0;
   int sec = 0, usec = 0;

   if (argus->hdr.type & ARGUS_MAR) {

   } else {
      struct ArgusTimeObject *dtime = &argus->canon.time;
      struct ArgusTime *stime = &dtime->dst.start;
      struct ArgusTime *ltime = &dtime->dst.end;

      sec  = ltime->tv_sec  - stime->tv_sec;
      usec = ltime->tv_usec - stime->tv_usec;
#if defined(ARGUS_NANOSECONDS)
      retn  = (sec * 1.0) + usec/1000000000.0;
#else
      retn  = (sec * 1.0) + usec/1000000.0;
#endif
   }

   return (retn);
}


double  
ArgusFetchDuration (struct ArgusRecordStruct *ns) 
{ 
   double retn = RaGetFloatDuration(ns);
   return (retn); 
} 
  
double
ArgusFetchSrcDuration (struct ArgusRecordStruct *ns)
{ 
   double retn = RaGetFloatSrcDuration(ns);
   return (retn); 
} 
  
double
ArgusFetchDstDuration (struct ArgusRecordStruct *ns)
{
   double retn = RaGetFloatDstDuration(ns);
   return (retn);
}


double
ArgusFetchSrcLoad (struct ArgusRecordStruct *ns)
{
   struct ArgusMetricStruct *m1 = NULL;
   float dur = 0.0;
   long long cnt1;
   double retn = 0.0;

   dur = ArgusFetchSrcDuration(ns);

   if ((m1 = (struct ArgusMetricStruct *) ns->dsrs[ARGUS_METRIC_INDEX]) != NULL) {
      cnt1 = m1->src.pkts; 
   } else {
      cnt1 = 0;
   }
           
   if (dur > 0.0)
      retn = (cnt1 * 1.0)/dur;

   return (retn);
}

double
ArgusFetchDstLoad (struct ArgusRecordStruct *ns)
{
   struct ArgusMetricStruct *m1 = NULL;
   struct timeval ts1buf, *ts1 = &ts1buf;
   struct timeval t1buf, *t1d = &t1buf;
   long long cnt1 = 0;
   float d1 = 0.0;
   double retn = 0;

   ts1->tv_sec  = ns->canon.time.src.start.tv_sec;
   ts1->tv_usec = ns->canon.time.src.start.tv_usec;

   t1d->tv_sec  = ns->canon.time.src.end.tv_sec;
   t1d->tv_usec = ns->canon.time.src.end.tv_usec;

   t1d->tv_sec  -= ts1->tv_sec; t1d->tv_usec -= ts1->tv_usec;
#if defined(ARGUS_NANOSECONDS)
   if (t1d->tv_usec < 0) {t1d->tv_sec--; t1d->tv_usec += 1000000000;}
   d1 = ((t1d->tv_sec * 1.0) + (t1d->tv_usec/1000000000.0));
#else
   if (t1d->tv_usec < 0) {t1d->tv_sec--; t1d->tv_usec += 1000000;}
   d1 = ((t1d->tv_sec * 1.0) + (t1d->tv_usec/1000000.0));
#endif
 
   if ((m1 = (struct ArgusMetricStruct *) ns->dsrs[ARGUS_METRIC_INDEX]) != NULL)
      cnt1 = m1->dst.pkts; 
 
   if (d1 > 0.0)
      retn = (cnt1 * 1.0)/d1;
                     
   return (retn);
}


double
ArgusFetchLoad (struct ArgusRecordStruct *ns)
{
   struct ArgusMetricStruct *m1 = NULL;
   struct timeval ts1buf, *ts1 = &ts1buf;
   struct timeval t1buf, *t1d = &t1buf;
   long long cnt1 = 0; 
   float d1 = 0.0; 
   double retn = 0;

   ts1->tv_sec  = ns->canon.time.src.start.tv_sec;
   ts1->tv_usec = ns->canon.time.src.start.tv_usec;

   t1d->tv_sec  = ns->canon.time.src.end.tv_sec;
   t1d->tv_usec = ns->canon.time.src.end.tv_usec;

   t1d->tv_sec  -= ts1->tv_sec; t1d->tv_usec -= ts1->tv_usec;
#if defined(ARGUS_NANOSECONDS)
   if (t1d->tv_usec < 0) {t1d->tv_sec--; t1d->tv_usec += 1000000000;}
   d1 = ((t1d->tv_sec * 1.0) + (t1d->tv_usec/1000000000.0));
#else
   if (t1d->tv_usec < 0) {t1d->tv_sec--; t1d->tv_usec += 1000000;}
   d1 = ((t1d->tv_sec * 1.0) + (t1d->tv_usec/1000000.0));
#endif

   if ((m1 = (struct ArgusMetricStruct *) ns->dsrs[ARGUS_METRIC_INDEX]) != NULL)
      cnt1 = m1->src.pkts + m1->dst.pkts; 

   if ((cnt1 > 0) && (d1 > 0.0))
      retn = (cnt1 * 1.0)/d1;
                    
   return (retn);
}


double
ArgusFetchLoss (struct ArgusRecordStruct *ns)
{
   double retn = 0.0;

   if (ns) {
      if (ns->hdr.type & ARGUS_MAR) {
      } else {
         struct ArgusFlow *flow = (struct ArgusFlow *)&ns->canon.flow;
         switch (flow->hdr.subtype & 0x3F) {
            case ARGUS_FLOW_CLASSIC5TUPLE: {
               switch ((flow->hdr.argus_dsrvl8.qual & 0x1F)) {
                  case ARGUS_TYPE_IPV4: {
                     switch (ns->canon.flow.ip_flow.ip_p) {
                        case IPPROTO_UDP: {
                           if (ns->canon.net.hdr.subtype == ARGUS_RTP_FLOW) {
                              struct ArgusRTPObject *rtp = (void *)&ns->canon.net.net_union.rtp;
                              retn = (rtp->sdrop + rtp->ddrop) * 1.0;
                           }
                           break;
                        }

                        case IPPROTO_ICMP: {
                           break;
                        }
                        case IPPROTO_TCP: {
                           struct ArgusTCPObject *tcp = (void *)&ns->canon.net.net_union.tcp;

                           if ((tcp != NULL) && (tcp->state != 0)) {
                              if (ns->canon.metric.src.pkts)
                                 retn = (tcp->src.retrans + tcp->dst.retrans) * 1.0;
                           }
                           break;
                        }
                        case IPPROTO_ESP: {
                           struct ArgusESPObject *esp = (void *)&ns->canon.net.net_union.esp;
                           if (esp != NULL) {
                              if (ns->canon.metric.src.pkts)
                                 retn = esp->lostseq * 1.0;
                           }
                           break;
                        }
                     }
                     break;
                  }

                  case ARGUS_TYPE_IPV6: {
                     switch (flow->ipv6_flow.ip_p) {
                        case IPPROTO_UDP: {
                           if (ns->canon.net.hdr.subtype == ARGUS_RTP_FLOW) {
                              struct ArgusRTPObject *rtp = (void *)&ns->canon.net.net_union.rtp;
                              retn = (rtp->sdrop + rtp->ddrop) * 1.0;
                           }
                           break;
                        }

                        case IPPROTO_ICMP: {
                           break;
                        }

                        case IPPROTO_TCP: {
                           struct ArgusTCPObject *tcp = (void *)&ns->canon.net.net_union.tcp;

                           if ((tcp != NULL) && (tcp->state != 0)) {
                              if (ns->canon.metric.src.pkts)
                                 retn = (tcp->src.retrans + tcp->dst.retrans) * 1.0;
                           }
                           break;
                        }
                     }
                  }
               }
               break;
            }
         }
      }
   }

   return (retn);
}


double
ArgusFetchSrcLoss (struct ArgusRecordStruct *ns)
{
   double retn = 0.0;

   if (ns) {
      if (ns->hdr.type & ARGUS_MAR) {
      } else {
         struct ArgusFlow *flow = (struct ArgusFlow *)&ns->canon.flow;
         switch (flow->hdr.subtype & 0x3F) {
            case ARGUS_FLOW_CLASSIC5TUPLE: {
               switch ((flow->hdr.argus_dsrvl8.qual & 0x1F)) {
                  case ARGUS_TYPE_IPV4: {
                     switch (ns->canon.flow.ip_flow.ip_p) {
                        case IPPROTO_UDP: {
                           if (ns->canon.net.hdr.subtype == ARGUS_RTP_FLOW) {
                              struct ArgusRTPObject *rtp = (void *)&ns->canon.net.net_union.rtp;
                              retn = rtp->sdrop * 1.0;
                           }
                           break;
                        }

                        case IPPROTO_ICMP: {
                           break;
                        }
                        case IPPROTO_TCP: {
                           struct ArgusTCPObject *tcp = (void *)&ns->canon.net.net_union.tcp;

                           if ((tcp != NULL) && (tcp->state != 0)) {
                              if (ns->canon.metric.src.pkts)
                                 retn = tcp->src.retrans * 1.0;
                           }
                           break;
                        }
                        case IPPROTO_ESP: {
                           struct ArgusESPObject *esp = (void *)&ns->canon.net.net_union.esp;
                           if (esp != NULL) {
                              if (ns->canon.metric.src.pkts)
                                 retn = esp->lostseq * 1.0;
                           }
                           break;
                        }
                     }
                     break;
                  }

                  case ARGUS_TYPE_IPV6: {
                     switch (flow->ipv6_flow.ip_p) {
                        case IPPROTO_UDP: {
                           if (ns->canon.net.hdr.subtype == ARGUS_RTP_FLOW) {
                              struct ArgusRTPObject *rtp = (void *)&ns->canon.net.net_union.rtp;
                              retn = rtp->sdrop * 1.0;
                           }
                           break;
                        }

                        case IPPROTO_ICMP: {
                           break;
                        }

                        case IPPROTO_TCP: {
                           struct ArgusTCPObject *tcp = (void *)&ns->canon.net.net_union.tcp;

                           if ((tcp != NULL) && (tcp->state != 0)) {
                              if (ns->canon.metric.src.pkts)
                                 retn = tcp->src.retrans * 1.0;
                           }
                           break;
                        }
                     }
                  }
               }
               break;
            }
         }
      }
   }

   return (retn);
}

double
ArgusFetchDstLoss (struct ArgusRecordStruct *ns)
{
   double retn = 0.0;

   if (ns) {
      if (ns->hdr.type & ARGUS_MAR) {
      } else {
         struct ArgusFlow *flow = (struct ArgusFlow *)&ns->canon.flow;
         switch (flow->hdr.subtype & 0x3F) {
            case ARGUS_FLOW_CLASSIC5TUPLE: {
               switch ((flow->hdr.argus_dsrvl8.qual & 0x1F)) {
                  case ARGUS_TYPE_IPV4: {
                     switch (ns->canon.flow.ip_flow.ip_p) {
                        case IPPROTO_UDP: {
                           if (ns->canon.net.hdr.subtype == ARGUS_RTP_FLOW) {
                              struct ArgusRTPObject *rtp = (void *)&ns->canon.net.net_union.rtp;
                              retn = rtp->ddrop * 1.0;
                           }
                        }

                        case IPPROTO_ICMP: {
                           break;
                        }
                        case IPPROTO_TCP: {
                           struct ArgusTCPObject *tcp = (void *)&ns->canon.net.net_union.tcp;

                           if ((tcp != NULL) && (tcp->state != 0)) {
                              if (ns->canon.metric.dst.pkts)
                                 retn = tcp->dst.retrans * 1.0;
                           }
                           break;
                        }
                        case IPPROTO_ESP: {
                           struct ArgusESPObject *esp = (void *)&ns->canon.net.net_union.esp;
                           if (esp != NULL) {
                              if (ns->canon.metric.dst.pkts)
                                 retn = esp->lostseq * 1.0;
                           }
                        }
                     }
                     break;
                  }

                  case ARGUS_TYPE_IPV6: {
                     switch (flow->ipv6_flow.ip_p) {
                        case IPPROTO_UDP: {
                           if (ns->canon.net.hdr.subtype == ARGUS_RTP_FLOW) {
                              struct ArgusRTPObject *rtp = (void *)&ns->canon.net.net_union.rtp;
                              retn = rtp->ddrop * 1.0;
                           }
                           break;
                        }

                        case IPPROTO_ICMP: {
                           break;
                        }

                        case IPPROTO_TCP: {
                           struct ArgusTCPObject *tcp = (void *)&ns->canon.net.net_union.tcp;

                           if ((tcp != NULL) && (tcp->state != 0)) {
                              if (ns->canon.metric.dst.pkts)
                                 retn = tcp->dst.retrans * 1.0;
                           }
                           break;
                        }
                     }
                  }
               }
               break;
            }
         }
      }
   }

   return (retn);
}


double
ArgusFetchPercentLoss (struct ArgusRecordStruct *ns)
{
   double retn = 0.0;
   int pkts = 0;

   if (ns) {
      retn = ArgusFetchLoss(ns);
      pkts = ns->canon.metric.src.pkts + ns->canon.metric.dst.pkts;
      if (pkts > 0) {
         retn = (retn * 100.0)/((pkts * 1.0 )+ retn);
      } else
         retn = 0.0;
   }

   return (retn);
}

double
ArgusFetchPercentSrcLoss (struct ArgusRecordStruct *ns)
{
   double retn = 0.0;
   int pkts = 0;

   if (ns) {
      retn = ArgusFetchSrcLoss(ns);
      pkts = ns->canon.metric.src.pkts;
      if (pkts > 0) {
         retn = (retn * 100.0)/((pkts * 1.0) + retn);
      } else
         retn = 0.0;
   }

   return (retn);
}

double
ArgusFetchPercentDstLoss (struct ArgusRecordStruct *ns)
{
   double retn = 0.0;
   int pkts = 0;

   if (ns) {
      retn = ArgusFetchDstLoss(ns);
      pkts = ns->canon.metric.dst.pkts;
      if (pkts > 0) {
         retn = (retn * 100.0)/((pkts * 1.0) + retn);
      } else
         retn = 0.0;
   }

   return (retn);
}


double
ArgusFetchSrcRate (struct ArgusRecordStruct *ns)
{
   struct ArgusMetricStruct *m1 = NULL;
   struct timeval ts1buf, *ts1 = &ts1buf;
   struct timeval t1buf, *t1d = &t1buf;
   long long cnt1 = 0;
   float d1, r1 = 0.0;
   double retn = 0;

   ts1->tv_sec  = ns->canon.time.src.start.tv_sec;
   ts1->tv_usec = ns->canon.time.src.start.tv_usec;

   t1d->tv_sec  = ns->canon.time.src.end.tv_sec;
   t1d->tv_usec = ns->canon.time.src.end.tv_usec;

   t1d->tv_sec  -= ts1->tv_sec; t1d->tv_usec -= ts1->tv_usec;
#if defined(ARGUS_NANOSECONDS)
   if (t1d->tv_usec < 0) {t1d->tv_sec--; t1d->tv_usec += 1000000000;}
   d1 = ((t1d->tv_sec * 1.0) + (t1d->tv_usec/1000000000.0));
#else
   if (t1d->tv_usec < 0) {t1d->tv_sec--; t1d->tv_usec += 1000000;}
   d1 = ((t1d->tv_sec * 1.0) + (t1d->tv_usec/1000000.0));
#endif

   if ((m1 = (struct ArgusMetricStruct *) ns->dsrs[ARGUS_METRIC_INDEX]) != NULL)
      cnt1 = m1->src.bytes * 8;

   if ((cnt1 > 0) && (d1 > 0.0))
      r1 = (cnt1 * 1.0)/d1;

   retn = r1;
   return (retn);
}

double
ArgusFetchDstRate (struct ArgusRecordStruct *ns)
{
   struct ArgusMetricStruct *m1 = NULL;
   struct timeval ts1buf, *ts1 = &ts1buf;
   struct timeval t1buf,  *t1d = &t1buf;
   float d1, r1 = 0.0;
   long long cnt1 = 0;
   double retn = 0;

   ts1->tv_sec  = ns->canon.time.src.start.tv_sec;
   ts1->tv_usec = ns->canon.time.src.start.tv_usec;

   t1d->tv_sec  = ns->canon.time.src.end.tv_sec;
   t1d->tv_usec = ns->canon.time.src.end.tv_usec;

   t1d->tv_sec  -= ts1->tv_sec; t1d->tv_usec -= ts1->tv_usec;
#if defined(ARGUS_NANOSECONDS)
   if (t1d->tv_usec < 0) {t1d->tv_sec--; t1d->tv_usec += 1000000000;}
   d1 = ((t1d->tv_sec * 1.0) + (t1d->tv_usec/1000000000.0));
#else
   if (t1d->tv_usec < 0) {t1d->tv_sec--; t1d->tv_usec += 1000000;}
   d1 = ((t1d->tv_sec * 1.0) + (t1d->tv_usec/1000000.0));
#endif

   if ((m1 = (struct ArgusMetricStruct *) ns->dsrs[ARGUS_METRIC_INDEX]) != NULL)
      cnt1 = m1->dst.bytes * 8;

   if ((cnt1 > 0) && (d1 > 0.0))
      r1 = (cnt1 * 1.0)/d1;

   retn = r1;
   return (retn);
}

double
ArgusFetchRate (struct ArgusRecordStruct *ns)
{
   struct ArgusMetricStruct *m1 = NULL;
   struct timeval ts1buf, *ts1 = &ts1buf;
   struct timeval t1buf, *t1d = &t1buf;
   long long cnt1 = 0;
   float d1, r1 = 0.0;
   double retn = 0;

   ts1->tv_sec  = ns->canon.time.src.start.tv_sec;
   ts1->tv_usec = ns->canon.time.src.start.tv_usec;

   t1d->tv_sec  = ns->canon.time.src.end.tv_sec;
   t1d->tv_usec = ns->canon.time.src.end.tv_usec;

   t1d->tv_sec  -= ts1->tv_sec; t1d->tv_usec -= ts1->tv_usec;
#if defined(ARGUS_NANOSECONDS)
   if (t1d->tv_usec < 0) {t1d->tv_sec--; t1d->tv_usec += 1000000000;}
   d1 = ((t1d->tv_sec * 1.0) + (t1d->tv_usec/1000000000.0));
#else
   if (t1d->tv_usec < 0) {t1d->tv_sec--; t1d->tv_usec += 1000000;}
   d1 = ((t1d->tv_sec * 1.0) + (t1d->tv_usec/1000000.0));
#endif

   if ((m1 = (struct ArgusMetricStruct *) ns->dsrs[ARGUS_METRIC_INDEX]) != NULL)
      cnt1 = (m1->src.bytes + m1->dst.bytes) * 8;

   if ((cnt1 > 0) && (d1 > 0.0))
      r1 = (cnt1 * 1.0)/d1;

   retn = r1;
   return (retn);
}

double
ArgusFetchAppByteRatio (struct ArgusRecordStruct *ns)
{
   struct ArgusMetricStruct *m1 = NULL;
   double retn =  0.0;

   if ((m1 = (struct ArgusMetricStruct *) ns->dsrs[ARGUS_METRIC_INDEX]) != NULL) {
      double nvalue = (m1->src.appbytes - m1->dst.appbytes) * 1.0;
      double dvalue = (m1->src.appbytes + m1->dst.appbytes) * 1.0;

      if (dvalue > 0)
         retn = nvalue / dvalue;
      else
         retn = -0.0;
   }
   return (retn);
}
