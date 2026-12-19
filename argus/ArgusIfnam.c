/*
 * Argus-5.0 Software. Argus files - Interface naming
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

#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif

#include <string.h>
#include <stdio.h>
#include <ctype.h>
#if defined(ARGUS_THREADS)
#include <pthread.h>
#endif
#include "argus_compat.h"
#include "ArgusModeler.h"
#include "ArgusSource.h"
#include "ArgusIfnam.h"

#define __NAMELENGTH 4

static inline int
__rot26(int c)
{
   if (!isalpha(c))
      return -1;

   if (c == 'z')
      c = 'a';
   else if (c == 'Z')
      c = 'A';
   else
      c++;

   return c;
}

static inline void
__shortname_next(char *ifnam)
{
   *ifnam = __rot26(*ifnam);
}

/* out := first letter of *in followed by the last 3 chars of *in */
static int
shortname_ethdev(char *in, char *out, size_t outlen)
{
   int nullterm;
   size_t inlen;

   if (outlen < __NAMELENGTH)
      return -ENOSPC;

   if (outlen == __NAMELENGTH)
      nullterm = 0;
   else
      nullterm = 1;

   while (outlen > 0)
      out[--outlen] = '\0';

   inlen = strlen(in);
   if (inlen <= __NAMELENGTH) {
      while (inlen > 0) {
         inlen--;
         out[inlen] = in[inlen];
      }
   } else {
      out[0] = *in;
      out[1] = in[inlen-3];
      out[2] = in[inlen-2];
      out[3] = in[inlen-1];
   }

   if (nullterm)
      out[4] = '\0';

   return 0;
}

static int
shortname_ethdev_check(char *ifnam, struct ArgusListStruct *ArgusDeviceList)
{
   struct ArgusDeviceStruct *dev;
   int ret = 0;

#if defined(ARGUS_THREADS)
   pthread_mutex_lock(&ArgusDeviceList->lock);
#endif
   dev = (struct ArgusDeviceStruct *)ArgusDeviceList->start;
   for (; dev; dev = (struct ArgusDeviceStruct *)dev->nxt) {
      if (!memcmp(ifnam, dev->trans.srcid.inf, __NAMELENGTH)) {
         ret = -1;
         break;
      }
   }
#if defined(ARGUS_THREADS)
   pthread_mutex_unlock(&ArgusDeviceList->lock);
   /* Running independent workers own their devices after startup. Reserve
    * those four-byte IDs when assigning a name to a hot-plugged interface. */
   if (!ret && ArgusSourceTask && ArgusSourceTask->ArgusDeviceList == ArgusDeviceList &&
       ArgusSourceTask->ArgusMonitorAll) {
      pthread_mutex_lock(&ArgusSourceTask->lock);
      for (int i = 0; i < ARGUS_MAXINTERFACE; i++) {
         struct ArgusSourceStruct *src = ArgusSourceTask->srcs[i];
         if (src && !memcmp(ifnam, src->trans.srcid.inf, __NAMELENGTH)) {
            ret = -1;
            break;
         }
      }
      pthread_mutex_unlock(&ArgusSourceTask->lock);
   }
#endif
   return ret;
}

/* out := first letter of *in followed by the last 3 alnum chars of *in */
int
shortname_ethdev_unique(char *in, char *out, size_t outlen,
                        struct ArgusListStruct *ArgusDeviceList)
{
   int ret;
   char *incopy;
   size_t inlen;

   /* Really only needed for Windows Transport Names */
   while (*in && !isalpha((unsigned char)*in))
      in++;

   incopy = strdup(in);
   if (incopy == NULL)
      return -1;

   inlen = strlen(incopy);
   while (inlen > 0 && !isalnum((unsigned char)incopy[inlen-1]))
      incopy[--inlen] = '\0';

   ret = shortname_ethdev(incopy, out, outlen);
   free(incopy);

   if (ret < 0)
      return ret;

   for (unsigned i = 0; out[0] && i < 26; i++) {
      if (!shortname_ethdev_check(out, ArgusDeviceList)) return 0;
      __shortname_next(out);
   }

   for (unsigned i = 0; i <= 0xfff; i++) {
      char candidate[__NAMELENGTH + 1];
      snprintf(candidate, sizeof(candidate), "i%03x", i);
      if (!shortname_ethdev_check(candidate, ArgusDeviceList)) {
         memcpy(out, candidate, __NAMELENGTH);
         return 0;
      }
   }
   return -ENOSPC;
}
