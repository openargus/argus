/*
 * Argus-5.0 Software. Argus files - Events processing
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
 * $Id: //depot/gargoyle/argus/argus/ArgusEvents.c#10 $
 * $DateTime: 2016/10/03 10:25:27 $
 * $Change: 3209 $
 */

#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif

#if !defined(ArgusEvents)
#define ArgusEvents
#endif

#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <math.h>
#if defined(HAVE_ZLIB_H)
#include <zlib.h>
#endif
 
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <ArgusUtil.h>
#include <argus_parser.h>
#include <argus_filter.h>
#include <ArgusEvents.h>


#if defined(ARGUS_THREADS)
#include <pthread.h>

void *ArgusEventsProcess(void *);
#endif



struct ArgusEventsStruct *
ArgusNewEvents ()
{
   struct ArgusEventsStruct *retn = NULL;

   if ((retn = (struct ArgusEventsStruct *) ArgusCalloc (1, sizeof (struct ArgusEventsStruct))) == NULL)
     ArgusLog (LOG_ERR, "ArgusNewEvents() ArgusCalloc error %s\n", strerror(errno));

   if ((retn->ArgusEventsList = ArgusNewList()) == NULL)
      ArgusLog (LOG_ERR, "ArgusNewEvents() ArgusNewList %s\n", strerror(errno));

#if defined(ARGUS_THREADS)
   pthread_mutex_init(&retn->lock, NULL);
#endif

#ifdef ARGUSDEBUG
   ArgusDebug (1, "ArgusNewEvents() returning retn 0x%x\n", retn);
#endif

   return (retn);
}

void
ArgusDeleteEvents (struct ArgusEventsStruct *events)
{
   struct ArgusEventsStruct *retn = NULL;

   if (events != NULL) {
#if defined(ARGUS_THREADS)
      pthread_mutex_destroy(&events->lock);
#endif
      if (events->ArgusEventsList != NULL) {
         ArgusDeleteList (events->ArgusEventsList, ARGUS_EVENT_LIST);
         events->ArgusEventsList =  NULL;
      }
      ArgusFree (events);
   }

#ifdef ARGUSDEBUG
   ArgusDebug (1, "ArgusDeleteEvents() returning retn 0x%x\n", retn);
#endif
}



void
ArgusInitEvents (struct ArgusEventsStruct *events)
{
   if (events == NULL)
      return;

   events->ArgusModel      = ArgusModel;
   events->ArgusSrc        = ArgusSourceTask;
   events->ArgusOutputList = ArgusOutputTask->ArgusInputList;

#if defined(ARGUS_THREADS)
   if ((events->ArgusEventsList != NULL) && (!(ArgusListEmpty(events->ArgusEventsList))))
      if ((pthread_create(&events->thread, NULL, ArgusEventsProcess, (void *) events)) != 0)
         ArgusLog (LOG_ERR, "ArgusNewEventProcessor() pthread_create error %s\n", strerror(errno));
#endif /* ARGUS_THREADS */

#ifdef ARGUSDEBUG
   ArgusDebug (1, "ArgusInitEvents() done\n");
#endif
}

void
ArgusCloseEvents (struct ArgusEventsStruct *events)
{
   if (events != NULL) {
      events->status |= ARGUS_SHUTDOWN;

#if defined(ARGUS_THREADS)
      if (events->thread) {
         pthread_cancel(events->thread);
         pthread_join(events->thread, NULL);
         events->thread = 0;
      }
#endif
   }

#ifdef ARGUSDEBUG
   ArgusDebug (1, "ArgusCloseEvents() done\n");
#endif
}

#if defined(ARGUS_THREADS)
struct ArgusRecordStruct *ArgusGenerateEventRecord (struct ArgusEventsStruct *, struct ArgusEventRecordStruct *, unsigned char);

int
ArgusSortEventList (const void *item1, const void *item2)
{
   struct ArgusEventRecordStruct *event1 = *(struct ArgusEventRecordStruct **) item1;
   struct ArgusEventRecordStruct *event2 = *(struct ArgusEventRecordStruct **) item2;
   int retn = 0;

   if ((retn = (event1->poptime.tv_sec - event2->poptime.tv_sec)) == 0)
      retn = (event1->poptime.tv_nsec - event2->poptime.tv_nsec);

   return (retn);
}


#if !defined(TIMEVAL_TO_TIMESPEC)
void TIMEVAL_TO_TIMESPEC (struct timeval *, struct timespec *);
void
TIMEVAL_TO_TIMESPEC (struct timeval *tvp, struct timespec *ts)
{
   ts->tv_sec  = tvp->tv_sec;
   ts->tv_nsec = tvp->tv_usec * 1000;
}
#endif

void *
ArgusEventsProcess(void *arg)
{
   struct ArgusEventsStruct *events = (struct ArgusEventsStruct *) arg;
   struct ArgusEventRecordStruct *evtarray[1024];
   struct ArgusEventRecordStruct *evt;
   struct timeval tvpbuf, *tvp = &tvpbuf;
   void *retn = NULL;
   int cnt, i;

   do {
      struct ArgusRecordStruct *rec = NULL;
      struct timespec tsbuf, *ts = &tsbuf;
      struct timespec rmtpb, *rmtp = &rmtpb;

      if (events->status & ARGUS_SHUTDOWN)
         break;

      if (!(ArgusListEmpty(events->ArgusEventsList))) {
         cnt = ArgusGetListCount(events->ArgusEventsList);
         if (cnt > sizeof(evtarray) / sizeof(evtarray[0]))
            ArgusLog(LOG_ERR, "Too many event sources (maximum 1024)");
         memset(evtarray, 0, sizeof(evtarray));

         for (i = 0; i < cnt; i++) {
            if ((evt = (void *)ArgusPopFrontList(events->ArgusEventsList, ARGUS_LOCK)) != NULL) {
               evtarray[i] = evt;
               if (evt->poptime.tv_sec == 0) {
                  gettimeofday(tvp, 0L);
                  TIMEVAL_TO_TIMESPEC(tvp, &evt->poptime);
                  evt->poptime.tv_sec   += evt->interval;
                  evt->remaining.tv_sec  = evt->interval;

               } else {
                  struct timeval tvpbuf, *tvp = &tvpbuf;
                  gettimeofday(tvp, 0L);
                  TIMEVAL_TO_TIMESPEC(tvp, ts);
                  evt->remaining.tv_sec  = evt->poptime.tv_sec - ts->tv_sec;
                  evt->remaining.tv_nsec = evt->poptime.tv_nsec - ts->tv_nsec;

                  while ((evt->remaining.tv_nsec < 0) && (evt->remaining.tv_sec > 0)) {
                     evt->remaining.tv_sec  -= 1;
                     evt->remaining.tv_nsec += 1000000000;
                  }
               }

               ArgusPushBackList(events->ArgusEventsList, (struct ArgusListRecord *) evt, ARGUS_LOCK);
            }
         }

         qsort (evtarray, cnt, sizeof(evt), ArgusSortEventList);

         evt = evtarray[0];
         *ts = evt->remaining;

         if (events->status & ARGUS_SHUTDOWN)
            break;

         if ((ts->tv_sec > 0) || ((ts->tv_sec == 0) && (ts->tv_nsec > 100))) {
            while (nanosleep (ts, rmtp)) {
               *ts = *rmtp;
               if ((rmtp->tv_sec == 0) && (rmtp->tv_nsec == 0))
                  break;
               if (events->status & ARGUS_SHUTDOWN)
                  break;
            }
         }

         if (events->status & ARGUS_SHUTDOWN)
            break;

         if ((rec = ArgusGenerateEventRecord(events, evt, ARGUS_STATUS)) != NULL)
            ArgusQueueOutput(events->ArgusOutputList, rec);

         if (evt->interval > 0) {
            gettimeofday(tvp, 0L);
            TIMEVAL_TO_TIMESPEC(tvp, &evt->poptime);
            evt->poptime.tv_sec   += evt->interval;
            evt->remaining.tv_sec  = evt->interval;

         } else {
            /* A one-shot event was requeued during the scheduling pass.
             * Remove it before releasing the list's ownership. */
            for (i = 0; i < cnt; i++) {
               struct ArgusListRecord *item = ArgusPopFrontList(events->ArgusEventsList, ARGUS_LOCK);
               if ((void *)item == evt)
                  break;
               ArgusPushBackList(events->ArgusEventsList, item, ARGUS_LOCK);
            }
            if (evt->entry)
               free(evt->entry);
            if (evt->method)
               free(evt->method);
            if (evt->filename)
               free(evt->filename);
            ArgusFree(evt);
            if (ArgusListEmpty(events->ArgusEventsList))
               break;
         }
      }

#ifdef ARGUSDEBUG
      ArgusDebug (1, "ArgusEventsProcess circuit done\n");
#endif

   } while (!(events->status & ARGUS_SHUTDOWN));

#ifdef ARGUSDEBUG
   ArgusDebug (1, "ArgusEventsProcess() exiting\n");
#endif

   pthread_exit(retn);
   return(retn);
}


#define ARGUS_MAX_OS_STATUS	64512
#define ARGUS_MAX_OS_BUF	65536


struct ArgusRecordStruct *
ArgusGenerateEventRecord (struct ArgusEventsStruct *events, struct ArgusEventRecordStruct *evt, unsigned char status)
{
   struct ArgusRecordStruct *retn = NULL;
   struct ArgusRecord *rec = NULL;
   int ocnt = 0, cnt = 0, tcnt = 0, len = ARGUS_MAX_OS_BUF;
   struct timeval now, then;

   if ((retn = (struct ArgusRecordStruct *) ArgusMallocListRecord (len)) == NULL)
      ArgusLog (LOG_ERR, "ArgusMallocListRecord returned NULL\n");

   memset ((char *)retn, 0, ARGUS_MAX_OS_STATUS);
   retn->hdr.type    = ARGUS_EVENT | ARGUS_VERSION;
   retn->hdr.cause   = status;

   gettimeofday(&then, 0L);

   rec = (struct ArgusRecord *) &retn->canon;

   if (strncmp(evt->method, "file", 4) == 0)  {
      int fd = 0;
      if ((fd = open(evt->filename, O_RDONLY)) > 0) {
#if defined(HAVE_ZLIB_H)
         if (evt->status & ARGUS_ZLIB_COMPRESS) {
            char buf[ARGUS_MAX_OS_STATUS], *ptr = buf;

            snprintf (buf, ARGUS_MAX_OS_STATUS - 1, "file=%s\n", evt->filename);
            tcnt = strlen(buf);
            if ((cnt = read(fd, &ptr[tcnt], (ARGUS_MAX_OS_STATUS - tcnt))) > 0) {
               uLong slen = cnt + tcnt, dlen = ARGUS_MAX_OS_STATUS;
               if (compress((Bytef *) &rec->argus_event.data.array, &dlen, (Bytef *)&buf, slen) != Z_OK)
                  ArgusLog (LOG_ERR, "compress problem %s", strerror(errno));
               ocnt = slen;
               cnt = dlen;
            }
         } else {
#endif
            char buf[ARGUS_MAX_OS_STATUS];

            snprintf(buf, ARGUS_MAX_OS_STATUS - 1, "file=%s\n", evt->filename);
            strlcpy(rec->argus_event.data.array, buf, ARGUS_MAX_OS_STATUS);
            tcnt = strlen(rec->argus_event.data.array);
            /* Security review Open Item #1 follow-up: `len` here is ARGUS_MAX_OS_BUF (65536), the
             * size of the *whole* allocated record (`retn`), not the space remaining in
             * data.array once its ~408-byte struct-header offset within that allocation is
             * accounted for. Using `len - tcnt` as the read() bound overflows the allocation by
             * ~408 bytes for a sufficiently large source file. The zlib-compressed sibling branch
             * above already uses the correct, smaller ARGUS_MAX_OS_STATUS bound -- use the same
             * constant here for consistency and correctness. */
            cnt = read(fd, &rec->argus_event.data.array[tcnt], ARGUS_MAX_OS_STATUS - tcnt);
            if (cnt > 0)
               cnt += tcnt;
            ocnt = cnt;
#if defined(HAVE_ZLIB_H)
         }
#endif
         close(fd);
      }

   } else 
   if (strncmp(evt->method, "prog", 4) == 0)  {
      char result[ARGUS_MAX_OS_STATUS], *ptr = NULL;
      int terror = 0, len = ARGUS_MAX_OS_STATUS;
      FILE *fd = NULL;

      memset(result, 0, sizeof(result));
      snprintf(result, ARGUS_MAX_OS_STATUS - 1, "prog=%s\n", evt->filename);
      tcnt = strlen(result);

      if ((fd = popen(evt->filename, "r")) != NULL) {
         ptr = NULL;
         clearerr(fd);
         while ((!(feof(fd))) && (!(ferror(fd))) && (len > tcnt)) {
            if ((ptr = fgets(&result[tcnt], len - tcnt, fd)) == NULL) {
               if (ferror(fd)) {
                  terror++;
                  break;
               }
            } else {
               tcnt += strlen(ptr);
               if (strlen(ptr) == 0)
                  break;
            }
         }

         if (terror == 0)
            ptr = result;
         else
            ptr = NULL;
         pclose(fd);

      } else
         ArgusLog (LOG_WARNING, "ArgusGenerateEvent: System error: popen(%s) %s\n", evt->filename, strerror(errno));

      if (ptr != NULL) {
         char buf[ARGUS_MAX_OS_STATUS];

#ifdef ARGUSDEBUG
         ArgusDebug (2, "ArgusGenerateEventRecord(%s:%s) returned %d bytes", evt->method, evt->filename, strlen(ptr));
#endif
#if defined(HAVE_ZLIB_H)
         if (evt->status & ARGUS_ZLIB_COMPRESS) {
            unsigned long slen = tcnt, dlen = ARGUS_MAX_OS_STATUS;
            if (compress((Bytef *) &rec->argus_event.data.array, &dlen, (Bytef *)ptr, slen) != Z_OK)
               ArgusLog (LOG_ERR, "compress problem %s", strerror(errno));
            ocnt = slen;
            cnt = dlen;
#ifdef ARGUSDEBUG
            ArgusDebug (2, "ArgusGenerateEventRecord(%s:%s) compress ratio %f", evt->method, evt->filename, cnt*1.0/ocnt*1.0);
#endif
         } else {
#endif
            ocnt = tcnt;
            strlcpy(buf, ptr, ARGUS_MAX_OS_STATUS);
            {
               /* data.array is declared as a fixed 8-byte placeholder (see argus_out.h) but is
                * actually used here as a variable-length trailing buffer within this record's
                * much larger ARGUS_MAX_OS_BUF allocation (see the F-28 writeup in
                * security-review/findings-log.md for the full explanation of this layout).
                * Route through a plain char * so the compiler's static
                * __builtin_object_size-based overflow check (which only sees the *declared*
                * 8-byte array, not the real allocation) doesn't misfire on strlcpy's explicit
                * size argument -- this is a compile-time false positive, not a real bug; the
                * actual runtime bound (ARGUS_MAX_OS_STATUS, matching buf's own size above) is
                * correct and unchanged. */
               char *dst = (char *) rec->argus_event.data.array;
               strlcpy(dst, buf, ARGUS_MAX_OS_STATUS);
               cnt = strlen(dst);
            }
#if defined(HAVE_ZLIB_H)
         }
#endif
      }
   }
/*
struct ArgusEventStruct {
   struct ArgusDSRHeader       event;
   struct ArgusTransportStruct trans;
   struct ArgusEventTimeStruct  time;
   struct ArgusDataStruct       data;
};


struct ArgusFarStruct {
   struct ArgusFlow flow;
};

struct ArgusRecord {
   struct ArgusRecordHeader hdr;
   union {
      struct ArgusMarStruct     mar;
      struct ArgusFarStruct     far;
      struct ArgusEventStruct event;
   } ar_un;
};
*/
   if (cnt > 0) {
      struct ArgusSourceStruct      *src = events->ArgusSrc;
      struct ArgusTimeObject       *time = &rec->argus_event.time;
      struct ArgusTransportStruct *trans = &rec->argus_event.trans;
      struct ArgusDataStruct       *data = &rec->argus_event.data;
      char *inf = NULL;
      int tlen = 1;

      gettimeofday(&now, 0L);

      time->hdr.type               = ARGUS_TIME_DSR;
      time->hdr.subtype            = ARGUS_TIME_ABSOLUTE_TIMESTAMP | ARGUS_TIME_SRC_START | ARGUS_TIME_SRC_END;
      time->hdr.argus_dsrvl8.qual  = ARGUS_TYPE_UTC_MICROSECONDS;
      time->hdr.argus_dsrvl8.len   = 5;
      tlen                        += time->hdr.argus_dsrvl8.len;

      retn->dsrs[ARGUS_TIME_INDEX] = &time->hdr;
      retn->dsrindex              |= 1 << ARGUS_TIME_INDEX;

      time->src.start.tv_sec       = then.tv_sec;
      time->src.start.tv_usec      = then.tv_usec;
      time->src.end.tv_sec         = now.tv_sec;
      time->src.end.tv_usec        = now.tv_usec;
      
      trans->hdr.type              = ARGUS_TRANSPORT_DSR;
      trans->hdr.subtype           = ARGUS_SRCID | ARGUS_SEQ;
      trans->hdr.argus_dsrvl8.qual = src->type & ~ARGUS_TYPE_INTERFACE;

      switch (src->type & ~ARGUS_TYPE_INTERFACE) {
         /* ARGUS_TYPE_STRING kept at 4 bytes intentionally, for V3 wire
          * compatibility -- see setArgusID() in ArgusSource.c for the
          * corresponding note. Safe to read via strlen() here because
          * setArgusID() bzero()s the full struct ArgusTransportStruct
          * before writing at most 4 bytes into a_un.str, leaving the
          * rest of the 16-byte a_un union (and str's own unwritten tail,
          * if the source string is under 4 bytes) zero-filled. */
         case ARGUS_TYPE_STRING: {
            tlen = strlen((const char *)&src->trans.srcid.a_un.str);
            bcopy(&src->trans.srcid.a_un.str, trans->srcid.a_un.str, tlen);
            break;
         }
         case ARGUS_TYPE_INT: {
            tlen = sizeof(src->trans.srcid.a_un.value);
            trans->srcid.a_un.value = src->trans.srcid.a_un.value;
            break;
         }
         case ARGUS_TYPE_IPV4: {
            tlen = sizeof(src->trans.srcid.a_un.ipv4);
            trans->srcid.a_un.ipv4 = src->trans.srcid.a_un.ipv4;
            break;
         }
         case ARGUS_TYPE_IPV6: {
            tlen = sizeof(src->trans.srcid.a_un.ipv6);
            bcopy(&src->trans.srcid.a_un.ipv6, trans->srcid.a_un.ipv6, tlen);
            break;
         }

         case ARGUS_TYPE_UUID  : {
            tlen = sizeof(src->trans.srcid.a_un.uuid);
            bcopy(&src->trans.srcid.a_un.uuid, trans->srcid.a_un.uuid, tlen);
            break;
         }
      }

      if ((inf = getArgusManInf(src)) != NULL) {
         trans->hdr.argus_dsrvl8.qual |= ARGUS_TYPE_INTERFACE;
         bcopy("evt0", &trans->srcid.inf, 4);
         tlen +=4;
      }

      trans->seqnum                = events->ArgusModel->ArgusSeqNum++;
      trans->hdr.argus_dsrvl8.len  = tlen + 2;

      retn->dsrs[ARGUS_TRANSPORT_INDEX] = &trans->hdr;
      retn->dsrindex |= 1 << ARGUS_TRANSPORT_INDEX;



      tlen                        += trans->hdr.argus_dsrvl8.len;

      data->hdr.type               = ARGUS_DATA_DSR;
      data->hdr.subtype            = ARGUS_LEN_16BITS | ARGUS_SRC_DATA;

      if (evt->status & ARGUS_ZLIB_COMPRESS)
         data->hdr.subtype        |= ARGUS_DATA_COMPRESS;

      len  = 2 + ((cnt + 3)/4);
      data->hdr.argus_dsrvl16.len  = len;
      data->count                  = cnt;
      data->size                   = ocnt;

      tlen += len;

      if ((retn->dsrs[ARGUS_SRCUSERDATA_INDEX] = ArgusCalloc(1, len * 4)) == NULL)
         ArgusLog (LOG_ERR, "ArgusGenerateEventRecord() ArgusCalloc error %s\n", strerror(errno));

      bcopy((char *)data, (char *)retn->dsrs[ARGUS_SRCUSERDATA_INDEX], len * 4);
      retn->dsrindex |= 1 << ARGUS_SRCUSERDATA_INDEX;

      retn->hdr.len = tlen;
      bcopy((char *)&retn->hdr, &rec->hdr, sizeof(rec->hdr));

#ifdef ARGUSDEBUG
      ArgusDebug (3, "ArgusGenerateEventRecord(%s:%s) retn 0x%x cnt %d ocnt %d", evt->method, evt->filename, retn, cnt, ocnt);
#endif
   } else {
      ArgusFreeListRecord(retn);
      retn = NULL;
   }

#ifdef ARGUSDEBUG
   ArgusDebug (2, "ArgusGenerateEventRecord(0x%x, %d) returning 0x%x", events, status, retn);
#endif

   return (retn);
}
#endif /* ARGUS_THREADS */
