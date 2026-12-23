/*
 * Argus-5.0 Software.  Argus files - UDP Protocol processing - Geneve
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

#if !defined(ArgusGeneve)
#define ArgusGeneve

#include <ArgusGeneve.h>

unsigned short ArgusParseGeneve (struct ArgusModelerStruct *, void *);

/*
 * Geneve header, draft-ietf-nvo3-geneve
 *
 *    0                   1                   2                   3
 *    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 *    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *    |Ver|  Opt Len  |O|C|    Rsvd.  |          Protocol Type        |
 *    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *    |        Virtual Network Identifier (VNI)       |    Reserved   |
 *    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *    |                    Variable Length Options                    |
 *    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *
 * Options:
 *    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *    |          Option Class         |      Type     |R|R|R| Length  |
 *    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *    |                      Variable Option Data                     |
 *    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */

struct genevehdr {
   unsigned char ver_opt;
   unsigned char flags;
   unsigned short ptype;
   unsigned int vni;
};

#define VER_SHIFT 6
#define HDR_OPTS_LEN_MASK 0x3F
#define OPT_LEN_MASK 0x1F

extern void *ArgusCreateIPv4Flow (struct ArgusModelerStruct *, struct ip *);
extern void *ArgusCreateIPv6Flow (struct ArgusModelerStruct *, struct ip6_hdr *);

unsigned short
ArgusParseGeneve (struct ArgusModelerStruct *model, void *ptr)
{
   unsigned short retn = 0;
   struct argus_geneve *gen = model->ArgusThisGeneve;
   struct genevehdr *genhdr = ptr;
   struct ip *ip = (struct ip *) model->ArgusThisUpHdr;
   unsigned char *start = model->ArgusThisUpHdr;
   int prefix = (unsigned char *)ptr - start;
   int captured = ArgusAvailableBytes(model, start), wire = model->ArgusThisLength;
   int len;

   if (prefix < 0 || captured - prefix < (int)sizeof(*genhdr))
      return 0;
   len = prefix + sizeof(*genhdr) + ((genhdr->ver_opt & HDR_OPTS_LEN_MASK) << 2);
   if (len > captured || genhdr->ver_opt >> VER_SHIFT)
      return 0;

   if (ip->ip_v == 4 ? ArgusCreateIPv4Flow(model, ip) != NULL :
                        ArgusCreateIPv6Flow(model, (struct ip6_hdr *)ip) != NULL) {
      bcopy(model->ArgusThisFlow, gen->tflow, sizeof(*model->ArgusThisFlow));
      gen->ver_opt = genhdr->ver_opt;
      gen->flags = genhdr->flags;
      gen->ptype = retn = ntohs(genhdr->ptype);
      gen->vni = ntohl(genhdr->vni) >> 8;

      model->ArgusThisEncaps |= ARGUS_ENCAPS_GENEVE;
      model->ArgusThisUpHdr = start + len;
      model->ArgusThisLength = wire - len;
      model->ArgusSnapLength = captured - len;

      if (ArgusDumpTask->ppc && (ArgusDumpTask->ppc[ARGUS_GENEVE_PROTO] == 1))
         model->ArgusMatchProtocol++;

#ifdef ARGUSDEBUG
      ArgusDebug (2, "ArgusParseGeneve(%p, %p) vni is %d\n", model, ptr, gen->vni);
#endif
   }
#ifdef ARGUSDEBUG
   ArgusDebug (1, "ArgusParseGeneve(%p, %p) returning %d\n", model, ptr, retn);
#endif
   return (retn);
}


#endif
