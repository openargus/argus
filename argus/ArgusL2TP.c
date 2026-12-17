/*
 * Argus-5.0 Software.  Argus files - UDP Protocol processing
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
 * $Id$
 * $DateTime: 2014/05/14 12:53:31 $
 * $Change: 2827 $
 */

#if !defined(ArgusL2TP)
#define ArgusL2TP

#include <ArgusL2TP.h>

unsigned short ArgusParseL2TP (struct ArgusModelerStruct *, void *);

unsigned short
ArgusParseL2TP (struct ArgusModelerStruct *model, void *vptr)
{
   unsigned char *ptr = vptr;
   int prefix = ptr - model->ArgusThisUpHdr;
   int captured = ArgusAvailableBytes(model, model->ArgusThisUpHdr) - prefix;
   int wire = model->ArgusThisLength - prefix;
   int header = 6; /* flags/version, tunnel ID, session ID */
   unsigned int flags;

   if (prefix < 0 || captured < header)
      return 0;
   flags = EXTRACT_16BITS(ptr);
   if ((flags & L2TP_VERSION_MASK) != L2TP_VERSION_L2TP || (flags & L2TP_FLAG_TYPE))
      return 0;
   if (flags & L2TP_FLAG_LENGTH) {
      int declared = EXTRACT_16BITS(ptr + 2);
      if (declared > wire)
         return 0;
      wire = declared;
      if (captured > wire)
         captured = wire;
      header += 2;
   }
   if (flags & L2TP_FLAG_SEQUENCE)
      header += 4;
   if (flags & L2TP_FLAG_OFFSET) {
      if (captured < header + 2)
         return 0;
      header += 2 + EXTRACT_16BITS(ptr + header);
   }
   if (header > captured)
      return 0;
   model->ArgusThisEncaps |= ARGUS_ENCAPS_L2TP;
   model->ArgusThisUpHdr = ptr + header;
   model->ArgusThisSnapEnd = ptr + captured;
   model->ArgusThisLength = wire - header;
   model->ArgusSnapLength = captured - header;
   return ETHERTYPE_PPP;
}


#endif
