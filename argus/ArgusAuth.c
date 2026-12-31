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


#ifdef ARGUS_SASL
#include <sasl/saslutil.h>

enum ArgusAuthPhase { AUTH_MECHANISM, AUTH_INITIAL_FLAG, AUTH_INITIAL, AUTH_STEP, AUTH_FINISHED };

struct ArgusAuthExchange {
   struct timespec started;
   enum ArgusAuthPhase phase;
   int result;
   char mechanism[512], line[8192];
   size_t used, sent, length;
   char *reply;
};

void
ArgusEndAuthentication(struct ArgusClientData *client)
{
   if (client->auth) {
      free(client->auth->reply);
      free(client->auth);
      client->auth = NULL;
   }
}

static int
ArgusAuthReply(struct ArgusAuthExchange *auth, const char *prefix, const char *data, unsigned int len)
{
   unsigned int used = 0;
   if (len > 65536) return SASL_BUFOVER;
   unsigned int size = 4 * ((len + 2) / 3) + 1;
   size_t n = strlen(prefix);
   auth->reply = malloc(n + size);
   if (!auth->reply) return SASL_NOMEM;
   memcpy(auth->reply, prefix, n);
   if (len && sasl_encode64(data, len, auth->reply + n, size, &used) != SASL_OK) return SASL_FAIL;
   auth->reply[n + used] = '\n';
   auth->length = n + used + 1;
   auth->sent = 0;
   return SASL_OK;
}

int
ArgusBeginAuthentication(struct ArgusClientData *client)
{
   unsigned int length;
   int count;
   const char *list;
   client->auth = calloc(1, sizeof(*client->auth));
   if (!client->auth || clock_gettime(CLOCK_MONOTONIC, &client->auth->started) < 0 ||
       sasl_listmech(client->sasl_conn, NULL, "{", ", ", "}", &list, &length, &count) != SASL_OK || !count)
      return SASL_FAIL;
   return ArgusAuthReply(client->auth, "S: ", list, length);
}

static int
ArgusAuthField(struct ArgusClientData *client, char *buf, unsigned int len)
{
   struct ArgusAuthExchange *auth = client->auth;
   const char *data = NULL;
   unsigned int size = 0;
   int result;
   switch (auth->phase) {
      case AUTH_MECHANISM:
         if (!len || len >= sizeof(auth->mechanism) || memchr(buf, 0, len)) return SASL_BADPROT;
         memcpy(auth->mechanism, buf, len);
         auth->phase = AUTH_INITIAL_FLAG;
         return SASL_OK;
      case AUTH_INITIAL_FLAG:
         if (len != 1) return SASL_BADPROT;
         if (*buf == 'Y') { auth->phase = AUTH_INITIAL; return SASL_OK; }
         if (*buf != 'N') return SASL_BADPROT;
         buf = NULL;
         len = 0;
         /* FALLTHROUGH */
      case AUTH_INITIAL:
         result = sasl_server_start(client->sasl_conn, auth->mechanism, buf, len, &data, &size);
         break;
      case AUTH_STEP:
         result = sasl_server_step(client->sasl_conn, buf, len, &data, &size);
         break;
      default: return SASL_BADPROT;
   }
   if (result == SASL_CONTINUE) {
      auth->phase = AUTH_STEP;
      return ArgusAuthReply(auth, "S: ", data, size);
   }
   auth->phase = AUTH_FINISHED;
   auth->result = result;
   if (result == SASL_OK) return ArgusAuthReply(auth, "D: ", NULL, 0);
   char prefix[32];
   snprintf(prefix, sizeof(prefix), "E: [%d]", result);
   data = sasl_errstring(result, NULL, NULL);
   return ArgusAuthReply(auth, prefix, data, strlen(data));
}

/* All socket operations are nonblocking. Consume exactly through the next
 * newline so a pipelined START stays in the socket for the command parser. */
int
ArgusAdvanceAuthentication(struct ArgusClientData *client)
{
   struct ArgusAuthExchange *auth = client->auth;
   struct timespec now;
   if (clock_gettime(CLOCK_MONOTONIC, &now) < 0 || now.tv_sec > auth->started.tv_sec + ARGUS_CLIENT_STARTUP_TIMEOUT ||
       (now.tv_sec == auth->started.tv_sec + ARGUS_CLIENT_STARTUP_TIMEOUT && now.tv_nsec >= auth->started.tv_nsec))
      return SASL_FAIL;
   for (int step = 0; step < 8; step++) {
      ssize_t n;
      if (auth->reply) {
         n = send(client->fd, auth->reply + auth->sent, auth->length - auth->sent, 0);
         if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return SASL_CONTINUE;
         if (n <= 0) return SASL_FAIL;
         auth->sent += n;
         if (auth->sent < auth->length) return SASL_CONTINUE;
         free(auth->reply);
         auth->reply = NULL;
      }
      if (auth->phase == AUTH_FINISHED) {
         int result = auth->result;
         ArgusEndAuthentication(client);
         return result;
      }
      char *cursor = auth->line + auth->used;
      n = recv(client->fd, cursor, sizeof(auth->line) - auth->used, MSG_PEEK);
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return SASL_CONTINUE;
      if (n <= 0) return SASL_BADPROT;
      char *end = memchr(cursor, '\n', n);
      n = recv(client->fd, cursor, end ? end - cursor + 1 : n, 0);
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return SASL_CONTINUE;
      if (n <= 0) return SASL_BADPROT;
      auth->used += n;
      if (cursor[n-1] != '\n') {
         if (auth->used == sizeof(auth->line)) return SASL_BADPROT;
         return SASL_CONTINUE;
      }
      size_t length = auth->used - 1;
      if (length && auth->line[length-1] == '\r') length--;
      unsigned int decoded;
      if (length < 3 || memcmp(auth->line, "C: ", 3) ||
          sasl_decode64(auth->line + 3, length - 3, auth->line, sizeof(auth->line), &decoded) != SASL_OK)
         return SASL_BADPROT;
      auth->used = 0;
      if (ArgusAuthField(client, auth->line, decoded) != SASL_OK) return SASL_FAIL;
   }
   return SASL_CONTINUE;
}

#endif 
