/*
 * Argus-5.0 Software. Argus files - Authentication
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
 * $Id: //depot/gargoyle/argus/argus/ArgusAuth.c#5 $
 * $DateTime: 2016/09/20 14:50:14 $
 * $Change: 3197 $
 */

/*
 * Copyright (c) 2000 Carnegie Mellon University.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * 3. The name "Carnegie Mellon University" must not be used to
 *    endorse or promote products derived from this software without
 *    prior written permission. For permission or any other legal
 *    details, please contact
 *      Office of Technology Transfer
 *      Carnegie Mellon University
 *      5000 Forbes Avenue
 *      Pittsburgh, PA  15213-3890
 *      (412) 268-4387, fax: (412) 268-7395
 *      tech-transfer@andrew.cmu.edu
 *
 * 4. Redistributions of any form whatsoever must retain the following
 *    acknowledgment:
 *    "This product includes software developed by Computing Services
 *     at Carnegie Mellon University (http://www.cmu.edu/computing/)."
 *
 * CARNEGIE MELLON UNIVERSITY DISCLAIMS ALL WARRANTIES WITH REGARD TO
 * THIS SOFTWARE, INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS, IN NO EVENT SHALL CARNEGIE MELLON UNIVERSITY BE LIABLE
 * FOR ANY SPECIAL, INDIRECT OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
 * AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING
 * OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 *
 * modified by Carter Bullard
 * QoSient, LLC
 *
 */

#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif

#if !defined(ArgusSasl)
#define ArgusSasl
#endif
 
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <ArgusOutput.h>
#include <ArgusSource.h>
#include <argus.h>


int ArgusAuthenticateClient (struct ArgusClientData *);
#ifdef ARGUS_SASL
static int ArgusGetSaslString(FILE *, char *, int);
static int ArgusSendSaslString(FILE *, const char *, unsigned int, int);

static int
ArgusNegotiateSasl(sasl_conn_t *conn, FILE *in, FILE *out)
{
   int retn;
   unsigned int rlen = 0;
   int len, mechnum = 0;
   char buf[8192], chosenmech[512];
   const char *data;
   if ((retn = sasl_listmech(conn, NULL, "{", ", ", "}", &data, &rlen, &mechnum)) != SASL_OK)
      return retn;
   if (!mechnum || ArgusSendSaslString(out, data, rlen, SASL_OK) < 0)
      return SASL_FAIL;

   if ((len = ArgusGetSaslString(in, chosenmech, sizeof(chosenmech))) <= 0 ||
       memchr(chosenmech, '\0', len) != NULL) {
#ifdef ARGUSDEBUG
      ArgusDebug (2, "ArgusAuthenticateClient: Error ArgusGetSaslString returned %d\n", len);
#endif
      return SASL_BADPROT;
   }

   if ((len = ArgusGetSaslString(in, buf, sizeof(buf))) != 1 ||
       (*buf != 'Y' && *buf != 'N')) {
#ifdef ARGUSDEBUG
      ArgusDebug (2, "ArgusAuthenticateClient: Error ArgusGetSaslString returned %d\n", len);
#endif
      return SASL_BADPROT;
   }

   if (*buf == 'Y') {
      if ((len = ArgusGetSaslString (in, buf, sizeof(buf))) < 0) {
#ifdef ARGUSDEBUG
         ArgusDebug (2, "ArgusAuthenticateClient: Error ArgusGetSaslString returned %d\n", len);
#endif
         return SASL_BADPROT;
      }
      retn = sasl_server_start(conn, chosenmech, buf, len, &data, &rlen);

   } else {
      retn = sasl_server_start(conn, chosenmech, NULL, 0, &data, &rlen);
   }

   if ((retn != SASL_OK) && (retn != SASL_CONTINUE)) {
      snprintf (buf, sizeof(buf), "%s", sasl_errstring(retn, NULL, NULL));
#ifdef ARGUSDEBUG
      ArgusDebug (2, "ArgusAuthenticateClient: Error starting SASL negotiation");
#endif
      ArgusSendSaslString(out, buf, strlen(buf), retn);
      return retn;
   }

   while (retn == SASL_CONTINUE) {
      if (ArgusSendSaslString(out, data, rlen, retn) < 0)
         return SASL_FAIL;

#ifdef ARGUSDEBUG
      ArgusDebug(2, "waiting for client reply...\n");
#endif
      len = ArgusGetSaslString(in, buf, sizeof(buf));

      if (len < 0) {
#ifdef ARGUSDEBUG
         ArgusDebug(2, "client disconnected ...\n");
#endif
         return SASL_BADPROT;
      }

      retn = sasl_server_step(conn, buf, len, &data, &rlen);
      if ((retn != SASL_OK) && (retn != SASL_CONTINUE)) {
         snprintf (buf, sizeof(buf), "%s", sasl_errstring(retn, NULL, NULL));
#ifdef ARGUSDEBUG
         ArgusDebug(2, "Authentication failed %s\n", sasl_errstring(retn, NULL, NULL));
#endif
         ArgusSendSaslString(out, buf, strlen(buf), retn);
         return retn;
      }
   }

   if (ArgusSendSaslString(out, NULL, 0, SASL_OK) < 0)
      return SASL_FAIL;
   return retn;
}

static FILE *
ArgusSaslStream(int fd, const char *mode)
{
   int copy = dup(fd);
   FILE *stream;
   if (copy < 0)
      return NULL;
   stream = fdopen(copy, mode);
   if (!stream)
      close(copy);
   return stream;
}
#endif

int
ArgusAuthenticateClient(struct ArgusClientData *client)
{
#ifdef ARGUS_SASL
   int status = SASL_FAIL;
   FILE *in = ArgusSaslStream(client->fd, "r");
   FILE *out = ArgusSaslStream(client->fd, "w");
   /* Do not read ahead into the record protocol or close its socket. */
   if (in && out && setvbuf(in, NULL, _IONBF, 0) == 0)
      status = ArgusNegotiateSasl(client->sasl_conn, in, out);
   if (in)
      fclose(in);
   if (out && fclose(out) != 0)
      status = SASL_FAIL;
   return status;
#else
   return -1;
#endif
}


#ifdef ARGUS_SASL

#include <stdio.h>
#include <ctype.h>
#include <stdarg.h>
#include <sysexits.h>

#include <sasl/sasl.h>
#include <sasl/saslutil.h>
#include <limits.h>

/* send/recv library for IMAP4 style literals. */

static int
ArgusSendSaslString(FILE *f, const char *s, unsigned int l, int mode)
{
   char error[32], *encoded = NULL;
   const char *prefix = "S: ";
   int written;
   if (mode == SASL_OK && l == 0)
      prefix = "D: ";
   else if (mode != SASL_OK && mode != SASL_CONTINUE) {
      snprintf(error, sizeof(error), "E: [%d]", mode);
      prefix = error;
   }
   if (l) {
      unsigned int size, used;
      if (!s || l > (UINT_MAX / 4 - 1) * 3)
         return -1;
      size = ((l + 2) / 3) * 4 + 1;
      encoded = malloc(size);
      if (!encoded)
         return -1;
      if (sasl_encode64(s, l, encoded, size, &used) != SASL_OK) {
         free(encoded);
         return -1;
      }
   }
   written = fprintf(f, "%s%s\n", prefix, encoded ? encoded : "");
   free(encoded);
   return written < 0 ? -1 : fflush(f);
}

static int
ArgusGetSaslString(FILE *f, char *buf, int buflen)
{
   unsigned int decoded;
   char *end;
   if (!fgets(buf, buflen, f) || strncmp(buf, "C: ", 3) != 0 ||
       (end = strchr(buf + 3, '\n')) == NULL)
      return -1;
   if (end > buf + 3 && end[-1] == '\r')
      end--;
   *end = '\0';
   if (sasl_decode64(buf + 3, end - (buf + 3), buf, buflen - 1, &decoded) != SASL_OK ||
       decoded >= (unsigned int)buflen)
      return -1;
   buf[decoded] = '\0';
   return decoded;
}

#endif 
