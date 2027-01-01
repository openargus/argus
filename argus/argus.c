/*
 * Argus-5.0 Software.  Argus files - Main argus processing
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
 * $Id: //depot/gargoyle/argus/argus/argus.c#18 $
 * $DateTime: 2016/10/27 18:40:41 $
 * $Change: 3232 $
 */

/*
 * argus - Audit Record Generation and Utilization System
 *
 * written by Carter Bullard
 * QoSient LLC
 *
 */

#ifdef HAVE_CONFIG_H
#include "argus_config.h"
#endif

#if !defined(Argus)
#define Argus
#endif

#define _GNU_SOURCE

#include <stdlib.h>
#include <limits.h>
#include <unistd.h>
#include <syslog.h>
#include <stdarg.h>

#if defined(HAVE_SYS_TYPES_H)
#include <sys/types.h>
#endif

#if defined(HAVE_SYS_WAIT_H)
#include <sys/wait.h>
#endif

#include <argus.h>

#if defined(ARGUS_TILERA)
#include <pass.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/netio.h>

#if defined(HAVE_UUID_UUID_H)
#include <uuid/uuid.h>
#else
#if defined(HAVE_UUID_H)
#include <uuid.h>
#endif
#endif

void bind_proc(int);
#endif

void ArgusParseResourceFile (struct ArgusModelerStruct *, char *, int);

char *ArgusPidFile = NULL;
pid_t ArgusSessionId = 0;
struct timeval ArgusNowTime;
char *ArgusPidPath = NULL;
int ArgusDaemon = 0;

#if defined(ARGUS_THREADS)
pthread_attr_t attrbuf, *ArgusAttr = &attrbuf;
#endif

#if defined(ARGUS_FLEXLM)
# include "argus_lic.h"
static void *license;
#endif

static void ArgusShutDown (void);
static int ArgusExitStatus;

void
usage(void)
{
   extern char version[];

   fprintf (stdout, "Argus Version %s\n", version);
   fprintf (stdout, "usage: %s [options] [-i interface] [filter-expression] \n", ArgusProgramName);
   fprintf (stdout, "usage: %s [options]  -r packetfile [filter-expression] \n\n", ArgusProgramName);

   fprintf (stdout, "options: -A                      Generate application byte metrics.\n");
   fprintf (stdout, "         -b                      dump filter compiler output.\n");
   fprintf (stdout, "         -B <addr[,addr]>        specify bind interface address(s).\n");
   fprintf (stdout, "         -c <dir>                daemon chroot directory.\n");
   fprintf (stdout, "         -C                      run in control plane monitoring mode.\n");
   fprintf (stdout, "         -d                      run Argus in daemon mode.\n");

#if defined(ARGUSDEBUG)
   fprintf (stdout, "         -D <level>              set debug reporting <level>.\n");
#endif

   fprintf (stdout, "         -e <value>              specify Argus Identifier <value>.\n");
   fprintf (stdout, "         -f                      don't stop when EOF is seen, but wait for more\n");
   fprintf (stdout, "                                 packets to arrive in packet capture file.\n");
   fprintf (stdout, "         -F <conffile>           read configuration from <conffile>.\n");
   fprintf (stdout, "         -h                      print help.\n");
   fprintf (stdout, "         -H <size>               specify flow hash table size (%d buckets).\n", ARGUS_HASHTABLESIZE);
   fprintf (stdout, "         -i <interface>          specify interface to use as a packet source.\n");
   fprintf (stdout, "             Supported formats:                                              \n");
   fprintf (stdout, "                -i ind:all                    open all as independent sources.\n");
   fprintf (stdout, "                -i dup:en0,en1/srcid          use two as duplex sources.     \n");
   fprintf (stdout, "                -i bond:en0,en1/srcid         use two as bonded interfaces.  \n");
   fprintf (stdout, "                -i dup:[bond:en0,en1],en2     complex specification.          \n");
   fprintf (stdout, "                -i en0/srcid -i en1/srcid     equivalent to '-i ind:en0/..'   \n");
   fprintf (stdout, "                -i en0 en1                     equivalent '-i bond:en0,en1')  \n");
   fprintf (stdout, "         -J                      generate packet performance data.\n");
   fprintf (stdout, "         -l                      list available network interfaces and exit.\n");
   fprintf (stdout, "         -M <secs>               set MAR Status Report Time Interval (%ss).\n", ARGUS_MARSTATUSTIMER);
   fprintf (stdout, "         -m                      turn on MAC Layer Reporting.\n");
   fprintf (stdout, "         -O                      turn off filter optimizer.\n");
   fprintf (stdout, "         -p                      request promiscuous capture.\n");
   fprintf (stdout, "         -P <portnum>            enable remote access on <portnum> (561).\n");
   fprintf (stdout, "         -r <file file ...>      use packet file as data source.\n");
   fprintf (stdout, "             Supported formats:                                              \n");
   fprintf (stdout, "                -r file file     open files as, discover packet formats\n");
   fprintf (stdout, "                -r cisco:file    open files and look for netflow records in packet payload\n");

   fprintf (stdout, "         -R                      generate response time data.\n");
   fprintf (stdout, "         -s <bytes>              set the packet snaplen size.\n");
   fprintf (stdout, "         -S <secs>               set FAR Status Report Time Interval (%ss).\n", ARGUS_FARSTATUSTIMER);
   fprintf (stdout, "         -t                      indicate that packetfile is MOAT Tsh format. \n");
   fprintf (stdout, "         -T <timescale>          replay input at a multiple of capture speed (1 = real time).\n");
   fprintf (stdout, "         -u <userid>             specify user id for daemon.\n");
   fprintf (stdout, "         -g <groupid>            specify group id for daemon.\n");
   fprintf (stdout, "         -U <bytes>              specify the number of user bytes to capture.\n");
   fprintf (stdout, "         -w <file [\"filter\"]>    write output to <file>, or '-', for stdout,\n");
   fprintf (stdout, "                                 against optional filter expression.\n");
   fprintf (stdout, "         -w <stream [\"filter\"]>  write output to URL based stream.\n");
   fprintf (stdout, "             Supported formats:                                              \n");
   fprintf (stdout, "                -w argus-udp://hostname[:port]    default port is 561.       \n");
   fprintf (stdout, "                -w udp://hostname[:port]          \n");
   fprintf (stdout, "                -w domain://path/to/socket        \n");
   fprintf (stdout, "                -w -                              write to stdout \n");
   fprintf (stdout, "         -X                      reset argus configuration.\n");
   fprintf (stdout, "         -Z                      generate packet size data.\n");
   fflush (stdout);
   exit (-1);
}


/*
 *  Argus main routine 
 *
 *  Argus main will:
 *       simply instantiate the source, modeler, and output tasks,
 *       parse out the command line options,
 *       initalize the tasks and then loop.
 *       Afterwards, it will delete all the tasks and exit();
 *
 */

#define ArgusEnvItems      2

char *ArgusResourceEnvStr [] = {
   "ARGUSHOME",
   "HOME",
};


#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ctype.h>


static char ArgusPidFileName[MAXPATHNAMELEN];
static int ArgusPidDir = -1, ArgusPidFd = -1;
static gid_t ArgusUserGroup = (gid_t)-1;
char * ArgusCreatePIDFile (struct ArgusSourceStruct *, char *, char *);
void setArgusEventDataRecord (char *);
extern void setArgusPcapBufSize (struct ArgusSourceStruct *, int);
extern void setArgusPcapDispatchNumber (struct ArgusSourceStruct *, int);
extern void setArgusInterfaceScanInterval (struct ArgusSourceStruct *, int);
extern void setArgusSflowExporterLimit (struct ArgusSourceStruct *, int);
extern void setArgusTunnelParsing (struct ArgusModelerStruct *, char *);
extern void setArgusTunnelInformation (struct ArgusModelerStruct *, char *);

#define ARGUS_MAX_INSTANCES	5


char *
ArgusCreatePIDFile (struct ArgusSourceStruct *src, char *pidpath, char *appname)
{
   char *dev = getArgusDevice(src), *name, text[64];
   struct stat st;
   if (!dev || !appname || strchr(appname, '/')) goto done;
   ArgusPidDir = open(pidpath ? pidpath : "/var/run", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
   if (ArgusPidDir < 0 || fstat(ArgusPidDir, &st) < 0 ||
       (st.st_uid != 0 && st.st_uid != geteuid()) || (st.st_mode & 0022)) goto done;
   name = strrchr(dev, '/');
   name = name ? name + 1 : dev;
   for (int i = 0; i < ARGUS_MAX_INSTANCES; i++) {
      struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
      int n = snprintf(ArgusPidFileName, sizeof(ArgusPidFileName), "%s.%s.%d.pid", appname, name, i);
      if (n < 0 || (size_t)n >= sizeof(ArgusPidFileName)) break;
      int fd = openat(ArgusPidDir, ArgusPidFileName,
                      O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
      if (fd < 0) break;
      if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
          st.st_uid != geteuid() || (st.st_mode & 0022)) { close(fd); break; }
      if (fcntl(fd, F_SETLK, &lock) < 0) {
         int occupied = errno == EAGAIN || errno == EACCES;
         close(fd);
         if (occupied) continue;
         break;
      }
      struct stat slot;
      if (fstatat(ArgusPidDir, ArgusPidFileName, &slot, AT_SYMLINK_NOFOLLOW) < 0 ||
          slot.st_dev != st.st_dev || slot.st_ino != st.st_ino) {
         /* A previous owner removed this slot between openat and F_SETLK. */
         close(fd);
         continue;
      }
      ssize_t count = pread(fd, text, sizeof(text) - 1, 0);
      if (count < 0) { close(fd); break; }
      text[count] = '\0';
      long pid = strtol(text, NULL, 10);
      if (pid > 0 && pid <= INT_MAX && (kill((pid_t)pid, 0) == 0 || errno != ESRCH)) {
         close(fd);
         continue;
      }
      n = snprintf(text, sizeof(text), "%ld\n", (long)getpid());
      if (ftruncate(fd, 0) < 0 || pwrite(fd, text, n, 0) != n) { close(fd); break; }
      ArgusPidFd = fd; /* retain the slot lock until shutdown */
      break;
   }
done:
   free(dev);
   if (ArgusPidFd >= 0) return ArgusPidFileName;
   if (ArgusPidDir >= 0) close(ArgusPidDir);
   ArgusPidDir = -1;
   return NULL;
}



static int
ArgusConfigIntegerBase(const char *name, const char *value, int min, int max, int base)
{
   char *end;
   errno = 0;
   long n = strtol(value, &end, base);
   if (end == value || errno == ERANGE || n < min || n > max)
      ArgusLog(LOG_ERR, "%s: expected an integer from %d to %d", name, min, max);
   while (isspace((unsigned char)*end))
      end++;
   if (*end)
      ArgusLog(LOG_ERR, "%s: expected an integer from %d to %d", name, min, max);
   return (int)n;
}

static int
ArgusConfigInteger(const char *name, const char *value, int min, int max)
{
   return ArgusConfigIntegerBase(name, value, min, max, 10);
}

static unsigned int
ArgusConfigFlowKey(const char *file, int line, const char *value)
{
   static const struct {
      const char *name;
      unsigned int flag;
   } terms[] = {
      { "CLASSIC_5_TUPLE", ARGUS_FLOW_KEY_CLASSIC5TUPLE },
      { "LAYER_2_MATRIX",  ARGUS_FLOW_KEY_LAYER_2_MATRIX },
      { "LAYER_3_MATRIX",  ARGUS_FLOW_KEY_LAYER_3_MATRIX },
      { "LAYER_2",         ARGUS_FLOW_KEY_LAYER_2 },
      { "VLAN",            ARGUS_FLOW_KEY_VLAN },
      { "LOCAL_MPLS",      ARGUS_FLOW_KEY_LOCAL_MPLS },
      { "COMPLETE_MPLS",   ARGUS_FLOW_KEY_COMPLETE_MPLS }
   };
   unsigned int key = 0, base;
   const char *p = value;

   /* Whitespace can separate terms or surround a single '+'. */
   for (;;) {
      unsigned int flag = 0;
      p += strspn(p, " \t");
      size_t len = strcspn(p, " \t+");
      if (!len)
         ArgusLog(LOG_ERR, "%s:%d: ARGUS_FLOW_KEY: missing term in '%s'", file, line, value);
      for (size_t i = 0; i < sizeof(terms) / sizeof(terms[0]); i++) {
         if (strlen(terms[i].name) == len && !strncasecmp(p, terms[i].name, len)) {
            flag = terms[i].flag;
            break;
         }
      }
      if (!flag)
         ArgusLog(LOG_ERR, "%s:%d: ARGUS_FLOW_KEY: unknown term '%.*s'", file, line, (int)len, p);
      if (key & flag)
         ArgusLog(LOG_ERR, "%s:%d: ARGUS_FLOW_KEY: repeated term '%.*s'", file, line, (int)len, p);
      key |= flag;
      p += len;
      p += strspn(p, " \t");
      if (!*p)
         break;
      if (*p == '+')
         p++;
   }

   base = key & (ARGUS_FLOW_KEY_CLASSIC5TUPLE | ARGUS_FLOW_KEY_LAYER_2_MATRIX | ARGUS_FLOW_KEY_LAYER_3_MATRIX);
   if (!base || (base & (base - 1)))
      ArgusLog(LOG_ERR, "%s:%d: ARGUS_FLOW_KEY: '%s' requires exactly one base: "
               "CLASSIC_5_TUPLE, LAYER_2_MATRIX or LAYER_3_MATRIX", file, line, value);
   if (base == ARGUS_FLOW_KEY_LAYER_2_MATRIX && (key & ARGUS_FLOW_KEY_LAYER_2))
      ArgusLog(LOG_ERR, "%s:%d: ARGUS_FLOW_KEY: LAYER_2_MATRIX already includes LAYER_2", file, line);
   if ((key & ARGUS_FLOW_KEY_LOCAL_MPLS) && (key & ARGUS_FLOW_KEY_COMPLETE_MPLS))
      ArgusLog(LOG_ERR, "%s:%d: ARGUS_FLOW_KEY: choose only one of LOCAL_MPLS and COMPLETE_MPLS", file, line);
   return key;
}

static int
ArgusBufferSize(const char *value)
{
   char *end;
   int scale = 1;
   errno = 0;
   long n = strtol(value, &end, 10);
   if (end == value || errno == ERANGE || n < 0)
      ArgusLog(LOG_ERR, "Invalid ARGUS_PCAP_BUF_SIZE");
   switch (*end) {
      case 'K': scale = 1000; end++; break;
      case 'M': scale = 1000000; end++; break;
      case 'G': scale = 1000000000; end++; break;
   }
   if (*end || n > INT_MAX / scale)
      ArgusLog(LOG_ERR, "Invalid ARGUS_PCAP_BUF_SIZE: expected 0..%d bytes (K/M/G optional)", INT_MAX);
   return n * scale;
}

static void
ArgusConfigureDataLength(struct ArgusModelerStruct *model, const char *value)
{
   int length = ArgusConfigInteger("ARGUS_CAPTURE_DATA_LEN", value, 0, ARGUS_MAXSNAPLEN);
   setArgusUserDataLen(model, length);
   if (getArgusSnapLen(ArgusSourceTask) != ARGUS_MAXSNAPLEN)
      setArgusSnapLen(ArgusSourceTask, length > ARGUS_MAXSNAPLEN - ARGUS_MINSNAPLEN ?
                      ARGUS_MAXSNAPLEN : length + ARGUS_MINSNAPLEN);
}

int
main (int argc, char *argv[])
{
   int commandlinew = 0, doconf = 0;
   static char path[MAXPATHNAMELEN];
   int dodebug = 0, i, pid = 0;
   int readoffline = 0;
   char *tmparg, *filter;

#if !defined(CYGWIN)
   extern char *optarg;
   extern int optind, opterr;
#endif

   struct stat statbuf;
   int op, commandlinei = 0;
#if defined(ARGUS_THREADS)
#if defined(_POSIX_THREAD_PRIORITY_SCHEDULING) && !defined(sun) && !defined(CYGWIN) && !defined(OpenBSD)
   int thread_policy;
   struct sched_param thread_param;
#if defined(HAVE_SCHED_GET_PRIORITY_MIN)
   int rr_min_priority, rr_max_priority;
#endif
#endif
   int status;
   size_t stacksize;
#endif

#if defined(ARGUS_FLEXLM)
   int borrow = 0;
   struct timeval borrow_expire = {0, 0};
   sigset_t blocked_signals, prev_blocked_signals;
#endif

   ArgusUid = getuid();
   ArgusGid = getgid();
   if (geteuid() != ArgusUid || getegid() != ArgusGid) {
      fputs("argus: setuid/setgid execution is unsupported; start the sensor as a managed service\n", stderr);
      return 1;
   }
   
   gettimeofday(&ArgusNowTime, 0L);

   uflag = 0;
   pflag = 6;


#ifdef CYGWIN
#endif
   
   if (strchr (argv[0], '/')) {
#if defined(HAVE_STRLCPY)
      strlcpy(path, argv[0], MAXPATHNAMELEN - 1);
#else
      bzero(path, MAXPATHNAMELEN);
      strncpy(path, argv[0], MAXPATHNAMELEN - 1);
#endif
      argv[0] = strrchr(argv[0], '/') + 1;
   }

   ArgusProgramName = argv[0];

#ifdef HAVE_SYSLOG
#ifndef LOG_PERROR
#define LOG_PERROR      LOG_CONS
#endif

   openlog (ArgusProgramName, LOG_PID | LOG_PERROR, LOG_DAEMON);
#endif

   for (i = 1; (i < argc); i++) {
      char *ptr = argv[i]; 
      if (ptr != NULL) {
         if (*ptr == '-') {
            ptr++;
            if ((*ptr == 0) || (isspace((int)*ptr)))
               break;
            do {
               switch (*ptr) {
                  case 'r':
                     readoffline = 1;
                     break;
                  case 'D': 
                     if (isdigit((int)*++ptr)) {
                        setArgusdflag (ArgusModel, atoi (ptr));
                     } else {
                        if (argv[i + 1] != NULL) {
                           if (isdigit((int)*argv[i + 1]))
                              setArgusdflag (ArgusModel, atoi (argv[++i]));
                        }
                     }
                     break;
#if defined(ARGUS_FLEXLM)
                  case 'E':
                     /* Borrow a license for the specified Expiration
                      * in number of days.
                      */
                     if (isdigit((int)*++ptr)) {
                        borrow = atoi(ptr);
                     } else {
                        if (isdigit((int)*argv[i + 1]))
                           borrow = atoi(argv[++i]);
                        else
                           break;
                     }
                     break;
#endif
                  case 'X': 
                  case 'F': 
                     doconf++; 
                     break; 
                   
                  default: {
                     if (dodebug) {
                        if (isdigit((int)*ptr)) {
                           setArgusdflag (ArgusModel, atoi (ptr));
                           dodebug = 0;
                        }
                     }
                  }
               }

            } while (isalpha((int)*++ptr));
         }
      }
   }

   if ((ArgusModel = ArgusNewModeler()) == NULL)
      ArgusLog (LOG_ERR, "Error Creating Modeler: Exiting.\n");

   if ((ArgusSourceTask = ArgusNewSource(ArgusModel)) == NULL)
      ArgusLog (LOG_ERR, "Error Creating Source Task: Exiting.\n");

   if ((ArgusDumpTask = ArgusNewDump(ArgusSourceTask, NULL)) == NULL)
      ArgusLog (LOG_ERR, "Error Creating Dump Task: Exiting.\n");

   ArgusModel->ArgusSrc = ArgusSourceTask;

   if ((ArgusOutputTask = ArgusNewOutput(ArgusSourceTask, ArgusModel)) == NULL)
      ArgusLog (LOG_ERR, "Error Creating Output Thread: Exiting.\n");

   setArgusFarReportInterval (ArgusModel, ARGUS_FARSTATUSTIMER);
   setArgusMarReportInterval (ArgusOutputTask,ARGUS_MARSTATUSTIMER);
   setArgusMarInfReportInterval (ArgusOutputTask,ARGUS_MARINTERFACETIMER);

   if (!doconf) {
      snprintf (path, MAXPATHNAMELEN - 1, "/etc/argus.conf");
      if (stat (path, &statbuf) == 0) {
         ArgusParseResourceFile (ArgusModel, path, readoffline);
      }
   }

    optind = 1; opterr = 0;

   while ((op = getopt (argc, argv, "AbB:c:CdD:e:E:fF:g:H:i:Jk:lmM:N:OP:pRr:S:s:tT:u:U:w:XZh")) != EOF) {
      switch (op) {
         case 'A': setArgusAflag(ArgusModel, 1); break;
         case 'b': setArgusbpflag (ArgusSourceTask, 1); break;
         case 'B': setArgusBindAddr (ArgusOutputTask, optarg); break;
         case 'c': 
            if ((chroot_dir = strdup(optarg)) == NULL)
                ArgusLog (LOG_ERR, "strdup %s", strerror(errno));
            break;
         case 'C': {
            setArgusCaptureFlag(ArgusSourceTask, 1);
            setArgusControlMonitor(ArgusModel);
            setArgusSnapLen(ArgusSourceTask, ARGUS_MAXSNAPLEN);
            break;
         }
         case 'd': ArgusDaemon = ArgusDaemon ? 0 : 1; break;
         case 'D': setArgusdflag (ArgusModel, atoi (optarg)); break;
         case 'e': ArgusParseSourceID(ArgusSourceTask, NULL, optarg); break;

         case 'H': setArgusHashTableSize(ArgusModel, ArgusConfigInteger("-H", optarg, 1, INT_MAX / sizeof(void *))); break;
         case 'E': /* handled above */ break;
         case 'f': setArgusfflag (ArgusSourceTask, 1); break;
         case 'F': ArgusParseResourceFile (ArgusModel, optarg, readoffline); break;

         case 'g': {
            struct group *gr;
            if ((gr = getgrnam(optarg)) == NULL)
                ArgusLog (LOG_ERR, "unknown group \"%s\"\n", optarg);
            new_gid = gr->gr_gid;
            endgrent();
            break;
         }

         case 'i': if (!readoffline) {
            char Istr[1024], *Iptr = Istr;
            size_t slen;

            if (!commandlinei++)
               clearArgusDevice(ArgusSourceTask);

            do {
               memset(Istr, 0, sizeof(Istr));
               if (*optarg == '"') {
                  if (Iptr[1] != '\0')
                     snprintf (Istr, 1024, "%s ", (&Iptr[1]));

                  while ((Iptr = strchr (Istr, '"')) == NULL) {
                     if ((optarg = argv[optind]) != NULL) {
                        snprintf (&Istr[strlen(Istr)], (1024 - strlen(Istr)), "%s ", optarg);
                        optind++;
                     } else
                        break;
                  }
                  optarg = Istr;

               } else
                  snprintf (&Istr[strlen(Istr)], (1024 - strlen(Istr)), "%s ", optarg);

               if ((optarg = argv[optind]) != NULL)
                  if (*optarg != '-')
                     optind++;

            } while (optarg && (*optarg != '-'));

            /* remove trailing space */
            slen = strlen(Istr);
            if (slen > 0 && Istr[slen-1] == ' ')
               Istr[slen-1] = '\0';

            setArgusDevice (ArgusSourceTask, Istr, ARGUS_LIVE_DEVICE, 0);
            break;
         }

         case 'J': setArgusGenerateTime  (ArgusModel, 1); break;
         case 'k': setArgusLogDisplayPriority (atoi(optarg)); break;
         case 'l': setArgusListInterfaces  (ArgusSourceTask, 1); break;
         case 'm': setArgusmflag (ArgusModel, 1); break;
         case 'M': setArgusMarReportInterval (ArgusOutputTask, optarg); break;
         case 'N': {
            char *ptr = NULL;

            if ((ptr = strchr (optarg, '-')) != NULL) {
               char *eptr = ptr + 1;
               ArgusSourceTask->sNflag = (int) strtol(optarg, (char **)&ptr, 10);
               if (ptr == optarg)
                  usage ();
               ArgusSourceTask->eNflag = (int) strtol(eptr, (char **)&ptr, 10);
               if (ptr == eptr)
                  usage ();

            } else {
               ArgusSourceTask->sNflag = 0;
               ArgusSourceTask->eNflag = (int) strtol(optarg, (char **)&ptr, 10);
               if (ptr == optarg)
                  usage ();
            }
            break;
         }

         case 'O': setArgusOflag  (ArgusSourceTask, 0); break;
         case 'P': setArgusPortNum(ArgusOutputTask, ArgusConfigInteger("-P", optarg, -1, 65535)); break;
         case 'p': setArguspflag (ArgusSourceTask, 1); break;
         case 'R': setArgusResponseStatus (ArgusModel, 1); break;
         case 'r': {
            char Rstr[1024], *Rptr = Rstr;
            do {
               if (*optarg == '"') {
                  if (Rptr[1] != '\0')
                     snprintf (Rstr, 1024, "%s ", (&Rptr[1]));

                  while ((Rptr = strchr (Rstr, '"')) == NULL) {
                     if ((optarg = argv[optind]) != NULL) {
                        snprintf (&Rstr[strlen(Rstr)], (1024 - strlen(Rstr)), "%s ", optarg);
                        optind++;
                     } else
                        break;
                  }
                  optarg = Rstr;
               }
               setArgusrfile  (ArgusSourceTask, optarg);
               if ((optarg = argv[optind]) != NULL)
                  if (*optarg != '-')
                     optind++;
            } while (optarg && (*optarg != '-'));
            break;
         }

         case 'S': setArgusFarReportInterval (ArgusModel, optarg); break;
         case 's': setArgusSnapLen (ArgusSourceTask, atoi(optarg)); break;
         case 't': setArgusMoatTshFile (ArgusSourceTask, 1); break;
         case 'T': {
            float value;
            char *nptr = optarg, *endptr;
            
            value = strtod(nptr, &endptr);
            if (nptr != endptr)
               setArgusRealTime (ArgusSourceTask, value);
            else
               usage ();
            break;
         }
         case 'u': {
            struct passwd *pw;
            if ((pw = getpwnam(optarg)) == NULL)
               ArgusLog (LOG_ERR, "unknown user \"%s\"\n", optarg);
            new_uid = pw->pw_uid;
            ArgusUserGroup = pw->pw_gid;
            endpwent();
            break;
         }
         case 'U': ArgusConfigureDataLength(ArgusModel, optarg); break;
         case 'w':
            if (!commandlinew++)
               clearArgusWfile();

            if ((tmparg = optarg) != NULL) {
               if ((*tmparg != '-') || ((*tmparg == '-') &&
                                       (!(strcmp (tmparg, "-"))))) {
                  if (argc == optind)
                     filter = NULL;
                  else {
                     filter = argv[optind];
                     if (*filter == '-') {
                        filter = NULL;
                     } else
                        optind++;
                     }
                  setArgusWfile (tmparg, filter);
                  break;
               }
            }
            usage();
            break;
         case 'X':
            clearArgusConfiguration(ArgusModel);
            commandlinew = commandlinei = 0;
            break;
         case 'Z': setArgusGeneratePacketSize(ArgusModel, 1); break;

         case 'h':
         default:
            usage ();
      }
   }

   setArgusArgv   (ArgusSourceTask, argv);
   setArgusOptind (ArgusSourceTask, optind);
   setArgusCmdBuf (ArgusSourceTask);

   if (ArgusSourceTask->ArgusCmdBuf != NULL) {
      free(ArgusSourceTask->ArgusInputFilter);
      ArgusSourceTask->ArgusInputFilter = ArgusSourceTask->ArgusCmdBuf;
      ArgusSourceTask->ArgusCmdBuf = NULL;
   }

   if (getArgusrfile(ArgusSourceTask) != NULL) {
      ArgusSourceTask->ArgusReadingOffLine++;

      if (!(getArgusRealTime(ArgusSourceTask))) {
         ArgusDaemon = 0;
         setArgusBindAddr(ArgusOutputTask, NULL);
         if (getArgusfflag (ArgusSourceTask) == 0) {
            setArgusPortNum(ArgusOutputTask, 0);
         }
      }
   }

   setArgusInterfaceStatus(ArgusSourceTask, 1);

   if ((daemonflag = ArgusDaemon) != 0) {
      if ((pid = fork ()) < 0) {
         ArgusLog (LOG_ERR, "Can't fork daemon %s", strerror(errno));
      } else {
         if (pid) {
            struct timespec ts = {0, 500000000};
            int status;

            nanosleep(&ts, NULL);
            waitpid(pid, &status, WNOHANG);
            if (kill(pid, 0) < 0) {
               exit (1);
            } else
               exit (0);

         } else {
            ArgusSessionId = setsid();

            if ((freopen ("/dev/null", "w", stdout)) == NULL)
               ArgusLog (LOG_ERR, "Cannot map stdout to /dev/null");

            if ((freopen ("/dev/null", "w", stderr)) == NULL)
               ArgusLog (LOG_ERR, "Cannot map stderr to /dev/null");

#ifdef HAVE_SYSLOG
            closelog ();
            openlog (ArgusProgramName, LOG_PID, LOG_DAEMON);
#endif
         }
      }
   }

#if defined(ARGUS_FLEXLM)
   if (borrow > 0) {
      gettimeofday(&borrow_expire, NULL);
      borrow_expire.tv_sec += (86400 * borrow);
   }

   sigfillset(&blocked_signals);
   if (pthread_sigmask(SIG_BLOCK, &blocked_signals, &prev_blocked_signals) != 0)
       ArgusLog(LOG_ERR, "unable to block all signals\n");

   license = ArgusLicenseInit((borrow > 0) ? &borrow_expire : NULL);
   ArgusLicenseCheckout(license); /* exits process on failure */
   sigemptyset(&blocked_signals);
   if (pthread_sigmask(SIG_SETMASK, &prev_blocked_signals, NULL) != 0)
       ArgusLog(LOG_ERR, "unable to unblock all signals\n");
#endif

// ArgusLog(LOG_INFO, "started");

#if defined(ARGUS_THREADS)
   pthread_mutex_init(&ArgusMainLock, NULL);
   if ((status = pthread_attr_init(ArgusAttr)) != 0)
      ArgusLog (LOG_ERR, "pthreads init error");

#if defined(_POSIX_THREAD_PRIORITY_SCHEDULING) && !defined(sun) && !defined(CYGWIN) && !defined(OpenBSD)
   if ((pthread_attr_getschedpolicy(ArgusAttr, &thread_policy)) != 0)
      ArgusLog (LOG_ERR, "pthreads get policy error");
   if ((pthread_attr_getschedparam(ArgusAttr, &thread_param)) != 0)
      ArgusLog (LOG_ERR, "pthreads get sched params error");
   if ((pthread_attr_setschedpolicy(ArgusAttr, SCHED_RR)) != 0)
      ArgusLog (LOG_ERR, "pthreads set SCHED_RR error");

#if defined(HAVE_SCHED_GET_PRIORITY_MIN)
   if ((rr_min_priority = sched_get_priority_min(SCHED_RR)) == -1)
      ArgusLog (LOG_ERR, "pthreads get priority min error");
   if ((rr_max_priority = sched_get_priority_max(SCHED_RR)) == -1)
      ArgusLog (LOG_ERR, "pthreads get priority max error");

   thread_param.sched_priority = (rr_max_priority + rr_min_priority)/2 + 1;

   if (thread_param.sched_priority > rr_max_priority)
      thread_param.sched_priority = rr_max_priority;
   if (thread_param.sched_priority < (rr_max_priority - 8))
      thread_param.sched_priority = rr_max_priority - 8;

   if ((pthread_attr_setschedparam(ArgusAttr, &thread_param)) != 0)
      ArgusLog (LOG_ERR, "pthreads set sched param error");
#endif
#else
#if defined(__sun__)
   pthread_attr_setschedpolicy(ArgusAttr, SCHED_RR);
#endif
#endif

   pthread_attr_setdetachstate(ArgusAttr, PTHREAD_CREATE_JOINABLE);
#endif

#if defined(ARGUS_THREADS) && defined(_POSIX_THREAD_ATTR_STACKSIZE)
#define ARGUS_MIN_STACKSIZE     0x10000000
 
   if (pthread_attr_getstacksize(ArgusAttr, &stacksize))
      ArgusLog (LOG_ERR, "pthreads get stacksize error");
 
   if (stacksize < ARGUS_MIN_STACKSIZE) {
      size_t nstacksize;
 
      if (pthread_attr_setstacksize(ArgusAttr, ARGUS_MIN_STACKSIZE))
         ArgusLog (LOG_ERR, "pthreads set stacksize error");
 
      if (pthread_attr_getstacksize(ArgusAttr, &nstacksize))
         ArgusLog (LOG_ERR, "pthreads get stacksize error");
 
#ifdef ARGUSDEBUG
      ArgusDebug (1, "stacksize from %d to %d", stacksize, nstacksize);
#endif                
   }                  
#endif

   /* Freeze model configuration before output, event, or source workers start. */
   ArgusModelTemplate = ArgusCloneModeler(ArgusModel);
   ArgusInitMallocList(sizeof(struct ArgusRecordStruct));

#if defined(HAVE_SOLARIS)
   sigignore(SIGPIPE);
#else
   (void) signal (SIGPIPE, SIG_IGN);
#endif
#ifdef SIGXFSZ
   /* Let write() report EFBIG so the other outputs can drain in either mode. */
   if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR)
      ArgusLog(LOG_ERR, "Cannot ignore SIGXFSZ: %s", strerror(errno));
#endif
 
   (void) signal (SIGHUP,  (void (*)(int)) ArgusScheduleShutDown);
   (void) signal (SIGINT,  (void (*)(int)) ArgusScheduleShutDown);
   (void) signal (SIGTERM, (void (*)(int)) ArgusScheduleShutDown);
   (void) signal (SIGUSR1, (void (*)(int)) ArgusUsr1Sig);
   (void) signal (SIGUSR2, (void (*)(int)) ArgusUsr2Sig);

   if (new_gid == (gid_t)-1 && new_uid != 0)
      new_gid = ArgusUserGroup;
   ArgusInitOutput(ArgusOutputTask);

   ArgusSourceProcess(ArgusSourceTask);

#ifdef ARGUSDEBUG
   ArgusDebug (1, "main() ArgusSourceProcess returned: shuting down");
#endif

   ArgusShutDown();

#ifdef HAVE_SYSLOG
   closelog();
#endif

   exit(ArgusExitStatus);
}


void
ArgusComplete ()
{

#define ARGUSPERFMETRICS		1

#if defined(ARGUSPERFMETRICS)
/*
   long long ArgusTotalPkts = 0, ArgusTotalIPPkts = 0;
   long long ArgusTotalNonIPPkts = 0;
*/
   struct timeval timediff;
   double totaltime;
   int i, len;
   char buf[256];

   long long ArgusTotalNewFlows;
   long long ArgusTotalClosedFlows;
   long long ArgusTotalSends;
   long long ArgusTotalBadSends;
   long long ArgusTotalUpdates;
   long long ArgusTotalCacheHits;

   char *ArgusIntStr[ARGUS_MAXINTERFACE];

   bzero(ArgusIntStr, sizeof(ArgusIntStr));
#endif

#if defined(ARGUSPERFMETRICS)
   for (i = 0; i < ARGUS_MAXINTERFACE; i++) {
      if (ArgusSourceTask->ArgusInterface[i].ArgusDevice != NULL) {
/*
         ArgusTotalPkts      += ArgusSourceTask->ArgusInterface[i].ArgusTotalPkts;
         ArgusTotalIPPkts    += ArgusSourceTask->ArgusInterface[i].ArgusTotalIPPkts;
         ArgusTotalNonIPPkts += ArgusSourceTask->ArgusInterface[i].ArgusTotalNonIPPkts;
*/
      }
   }
   if (ArgusSourceTask->ArgusEndTime.tv_sec == 0)
      gettimeofday (&ArgusSourceTask->ArgusEndTime, 0L);

   if (ArgusSourceTask->ArgusStartTime.tv_sec == 0)
      ArgusSourceTask->ArgusStartTime = ArgusSourceTask->ArgusEndTime;

   bzero(buf, sizeof(buf));

   timediff.tv_sec  = ArgusSourceTask->ArgusEndTime.tv_sec  - ArgusSourceTask->ArgusStartTime.tv_sec;
   timediff.tv_usec = ArgusSourceTask->ArgusEndTime.tv_usec - ArgusSourceTask->ArgusStartTime.tv_usec;
 
   if (timediff.tv_usec < 0) {
#if defined(ARGUS_NANOSECONDS)
      timediff.tv_usec += 1000000000;
#else
      timediff.tv_usec += 1000000;
#endif
      timediff.tv_sec--;
   }
 
#if defined(ARGUS_NANOSECONDS)
   totaltime = (double) timediff.tv_sec + (((double) timediff.tv_usec)/1000000000.0);
#else
   totaltime = (double) timediff.tv_sec + (((double) timediff.tv_usec)/1000000.0);
#endif

   for (i = 0; i < ARGUS_MAXINTERFACE; i++) {
      char sbuf[MAXSTRLEN];
      if (ArgusSourceTask->ArgusInterface[i].ArgusDevice != NULL) {
         snprintf (sbuf, sizeof(sbuf), "%s\n    Total Pkts %8lld  Rate %f\n",
                     ArgusSourceTask->ArgusInterface[i].ArgusDevice->name, ArgusSourceTask->ArgusInterface[i].ArgusTotalPkts,
                     ArgusSourceTask->ArgusInterface[i].ArgusTotalPkts/totaltime);
         ArgusIntStr[i] = strdup(sbuf);
      }
   }

#endif

   ArgusCloseEvents (ArgusEventsTask);
   ArgusCloseSource (ArgusSourceTask);
   if (ArgusModelTemplate != NULL)
      ArgusCloseModeler (ArgusModelTemplate);
#if defined(ARGUS_THREADS)
   /* Only the worker models were initialized. Queue one final STOP after
    * all producers have finished, including their last management deltas. */
   ArgusModel->ArgusOutputList = ArgusOutputTask->ArgusInputList;
#endif
   ArgusCloseModeler (ArgusModel);
   ArgusCloseOutput (ArgusOutputTask);
   if (ArgusOutputTask->ArgusFileError)
      ArgusExitStatus = EXIT_FAILURE;

#if defined(ARGUSPERFMETRICS)
   ArgusTotalNewFlows    = ArgusModel->ArgusTotalNewFlows;
   ArgusTotalClosedFlows = ArgusModel->ArgusTotalClosedFlows;
   ArgusTotalSends       = ArgusModel->ArgusTotalSends;
   ArgusTotalBadSends    = ArgusModel->ArgusTotalBadSends;
   ArgusTotalUpdates     = ArgusModel->ArgusTotalUpdates;
   ArgusTotalCacheHits   = ArgusModel->ArgusTotalCacheHits;
#endif

   ArgusFree(ArgusOutputTask);
   if (ArgusModelTemplate != NULL) {
      ArgusFree(ArgusModelTemplate);
      ArgusModelTemplate = NULL;
   }
   ArgusFree(ArgusModel);

   ArgusDeleteEvents(ArgusEventsTask);
   ArgusDeleteSource(ArgusSourceTask);

#if defined(ARGUSPERFMETRICS)
   len = (int) strlen(ArgusProgramName);
   for (i = 0; i < len; i++)
      buf[i] = ' ';

   if (ArgusTotalNewFlows > 0) {
      extern long long ArgusAllocTotal, ArgusFreeTotal;

      fprintf (stderr, "%s: Time %d.%06d Flows %-8lld  Closed %-8lld  Sends %-8lld  BSends %-8lld\n",
                         ArgusProgramName, (int)timediff.tv_sec, (int)timediff.tv_usec,
                         ArgusTotalNewFlows,  ArgusTotalClosedFlows,
                         ArgusTotalSends, ArgusTotalBadSends);
      fprintf (stderr, "%*s  Updates %-8lld Cache %-8lld\n", (int)strlen(ArgusProgramName), " ",
                         ArgusTotalUpdates, ArgusTotalCacheHits);
      fprintf (stderr, "%*s  Total Memory %-8lld Free %-8lld\n", (int)strlen(ArgusProgramName), " ",
                         ArgusAllocTotal, ArgusFreeTotal);
   }
   for (i = 0; i < ARGUS_MAXINTERFACE; i++) {
      if (ArgusIntStr[i] != NULL) {
         fprintf (stderr, "Source: %s\n", ArgusIntStr[i]);
         free(ArgusIntStr[i]);
      }
   }

#endif
}


char *ArgusSignalTable [] = { "Normal Shutdown",
"SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP",
"SIGABRT", "SIGBUS", "SIGFPE", "SIGKILL", "SIGUSR1",
"SIGSEGV", "SIGUSR2", "SIGPIPE", "SIGALRM", "SIGTERM",
"SIGSTKFLT", "SIGCHLD", "SIGCONT", "SIGSTOP", "SIGTSTP",
"SIGTTIN", "SIGTTOU", "SIGURG", "SIGXCPU", "SIGXFSZ",
"SIGVTALRM", "SIGPROF", "SIGWINCH", "SIGIO",
};

atomic_int ArgusShutDownFlag = 0;
static volatile sig_atomic_t ArgusShutDownSig = 0;

#if defined(HAVE_BACKTRACE)
#include <execinfo.h>

void
ArgusBacktrace (void)
{
      void* callstack[128];
      int i, frames = backtrace(callstack, 128);
      char** strs = backtrace_symbols(callstack, frames);

      for (i = 0; i < frames; ++i) {
         ArgusLog(LOG_WARNING, "%s", strs[i]);
      }
      free(strs);
}
#endif

void
ArgusScheduleShutDown (int sig)
{
   /* Workers and the source manager poll this flag. Keep logging, locks
    * and access to the source lifetime out of the signal handler. */
   ArgusShutDownSig = sig;
   ArgusShutDownFlag = 1;
}

static void
ArgusShutDown (void)
{
#if defined(ARGUSDEBUG)
#if defined(HAVE_BACKTRACE)
   if (Argusdflag > 1) {
      ArgusLog(LOG_WARNING, "ArgusShutDown(%d)", ArgusShutDownSig);
      ArgusBacktrace();
   }
#endif
#endif


#ifdef ARGUSDEBUG
   if (Argusdflag >= 1)
      fprintf(stderr, "\n");

   ArgusDebug (1, "ArgusShutDown(%s)\n\n", ArgusSignalTable[ArgusShutDownSig]);
#endif 

   ArgusComplete ();

   if (ArgusPidFile) {
      /* A permanently dropped service may no longer be able to unlink in
       * /var/run. Invalidate its PID through the still-locked descriptor. */
      struct stat held, named;
      int removed = fstat(ArgusPidFd, &held) == 0 &&
          fstatat(ArgusPidDir, ArgusPidFile, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
          held.st_ino == named.st_ino && held.st_dev == named.st_dev &&
          unlinkat(ArgusPidDir, ArgusPidFile, 0) == 0;
      if (!removed && ftruncate(ArgusPidFd, 0) < 0)
         ArgusLog(LOG_WARNING, "cannot clear pid file %s: %s", ArgusPidFile, strerror(errno));
      close(ArgusPidFd);
      close(ArgusPidDir);
   }

   if (ArgusPidPath)
      free (ArgusPidPath);

   ArgusDeleteMallocList();

   if (daemonflag)
      ArgusLog(LOG_INFO, "stopped");

#if defined(ARGUS_FLEXLM)
   ArgusLicenseCheckin(license);
   ArgusLicenseCleanup(license);
#endif

#ifdef ARGUSDEBUG
   ArgusDebug (1, "ArgusShutDown()\n");
#endif 
}


void
setArgusBindAddr (struct ArgusOutputStruct *output, char *value)
{
   if (value && (strcmp(value, "null") == 0))
      value = NULL;
   if (value) {
      if (output->ArgusBindAddrs == NULL)
         output->ArgusBindAddrs = ArgusNewList();

      struct ArgusBindAddrStruct *baddr;
      char *tok, *ptr = value, *saveptr = NULL;

      while ((tok = strtok_r (ptr, ", \t", &saveptr)) != NULL) {

         if ((baddr = (struct ArgusBindAddrStruct *) ArgusCalloc(1, sizeof(*baddr))) == NULL)
            ArgusLog (LOG_ERR, "setArgusBindAddr ArgusCalloc %s\n", strerror(errno));

         baddr->addr = strdup(tok);
         ArgusPushBackList(output->ArgusBindAddrs, (struct ArgusListRecord *) baddr, ARGUS_LOCK);
         ptr = NULL;
      }

   } else {
      if (output->ArgusBindAddrs != NULL) {
         ArgusDeleteList(output->ArgusBindAddrs, ARGUS_BIND_ADDR_LIST);
         output->ArgusBindAddrs = NULL;
      }
   }
}


char *
getArgusBindAddr (struct ArgusOutputStruct *output)
{
   char *retn = NULL;

   if (output->ArgusBindAddrs != NULL) {
      if (output->ArgusBindAddrs->start) { 
         struct ArgusBindAddrStruct *baddr = (void *) output->ArgusBindAddrs->start;

         retn = baddr->addr;
      }
   }

   return(retn);
}

void
setArguspidflag (int value)
{
   pidflag = value;
}

int
getArguspidflag ()
{
   return (pidflag);
}

#define ARGUS_RCITEMS				78

#define ARGUS_MONITOR_ID			0
#define ARGUS_MONITOR_ID_INCLUDE_INF		1
#define ARGUS_DAEMON				2
#define ARGUS_ACCESS_PORT			3
#define ARGUS_INTERFACE				4
#define ARGUS_OUTPUT_FILE			5
#define ARGUS_SET_PID 				6
#define ARGUS_PID_PATH				7
#define ARGUS_GO_PROMISCUOUS			8
#define ARGUS_FLOW_STATUS_INTERVAL		9
#define ARGUS_MAR_STATUS_INTERVAL		10
#define ARGUS_CAPTURE_DATA_LEN			11
#define ARGUS_GENERATE_START_RECORDS		12
#define ARGUS_GENERATE_RESPONSE_TIME_DATA	13
#define ARGUS_GENERATE_JITTER_DATA		14
#define ARGUS_GENERATE_MAC_DATA			15
#define ARGUS_DEBUG_LEVEL			16
#define ARGUS_FILTER_OPTIMIZER			17
#define ARGUS_FILTER				18
#define ARGUS_PACKET_CAPTURE_FILE		19
#define ARGUS_PACKET_CAPTURE_ON_ERROR		20
#define ARGUS_PACKET_CAPTURE_ON_PROTO		21
#define ARGUS_MIN_SSF				22
#define ARGUS_MAX_SSF				23
#define ARGUS_COLLECTOR				24
#define ARGUS_FLOW_TYPE				25
#define ARGUS_FLOW_KEY				26
#define ARGUS_GENERATE_APPBYTE_METRIC		27
#define ARGUS_CHROOT_DIR			28
#define ARGUS_SETUSER_ID			29
#define ARGUS_SETGROUP_ID			30
#define ARGUS_GENERATE_TCP_PERF_METRIC		31
#define ARGUS_GENERATE_BIDIRECTIONAL_TIMESTAMPS 32
#define ARGUS_GENERATE_PACKET_SIZE		33
#define ARGUS_ENV				34
#define ARGUS_CAPTURE_FULL_CONTROL_DATA         35
#define ARGUS_SELF_SYNCHRONIZE                  36
#define ARGUS_EVENT_DATA                        37
#define ARGUS_JITTER_HISTOGRAM                  38
#define ARGUS_OUTPUT_STREAM                     39
#define ARGUS_KEYSTROKE				40
#define ARGUS_KEYSTROKE_CONF			41
#define ARGUS_TUNNEL_DISCOVERY			42
#define ARGUS_IP_TIMEOUT			43
#define ARGUS_TCP_TIMEOUT			44
#define ARGUS_ICMP_TIMEOUT			45
#define ARGUS_IGMP_TIMEOUT			46
#define ARGUS_FRAG_TIMEOUT			47
#define ARGUS_ARP_TIMEOUT			48
#define ARGUS_OTHER_TIMEOUT			49
#define ARGUS_TRACK_DUPLICATES			50
#define ARGUS_PCAP_BUF_SIZE			51
#define ARGUS_OS_FINGERPRINTING			52
#define ARGUS_CONTROLPLANE_PROTO		53
#define ARGUS_PCAP_DISPATCH_NUM			54
#define ARGUS_HASHTABLE_SIZE			55
#define ARGUS_GENERATE_HASH_METRICS		56
#define ARGUS_INTERFACE_SCAN_INTERVAL		57
#define ARGUS_LOG_DISPLAY_PRIORITY		58
#define ARGUS_MAR_INTERFACE_INTERVAL		59
#define ARGUS_TIMESTAMP_TYPE			60
#define ARGUS_DEDUP				61
#define ARGUS_PACKET_SIZE_HISTOGRAM		62
#define ARGUS_TUNNEL_PARSING			63
#define ARGUS_TUNNEL_INFORMATION		64
#define ARGUS_BIND_IP				65
#define ARGUS_ENCAPS_CAPTURE			66
#define ARGUS_TCP_FALLOW_TIMEOUT		67
#define ARGUS_SFLOW_MAX_EXPORTERS		68
#define ARGUS_GENERATE_CREATION_TIME		69
#define ARGUS_PRP0_HEURISTIC                    70
#define ARGUS_FLOW_CACHE_MAX_FLOWS              71
#define ARGUS_NETFLOW_MAX_EXPORTERS_PER_SENDER  72
#define ARGUS_GENERATE_LOCALITY                 73
#define ARGUS_INTERFACE_ADDRESS                 74
#define ARGUS_NETFLOW_MAX_EXPANSION             75
#define ARGUS_NETFLOW_QUEUE_BYTES               76
#define ARGUS_MAR_INTERFACE_REPORTING           77

char *ArgusResourceFileStr [ARGUS_RCITEMS] = {
   "ARGUS_MONITOR_ID=",
   "ARGUS_MONITOR_ID_INCLUDE_INF=",
   "ARGUS_DAEMON=",
   "ARGUS_ACCESS_PORT=",
   "ARGUS_INTERFACE=",
   "ARGUS_OUTPUT_FILE=",
   "ARGUS_SET_PID=",
   "ARGUS_PID_PATH=",
   "ARGUS_GO_PROMISCUOUS=",
   "ARGUS_FLOW_STATUS_INTERVAL=",
   "ARGUS_MAR_STATUS_INTERVAL=",
   "ARGUS_CAPTURE_DATA_LEN=",
   "ARGUS_GENERATE_START_RECORDS=",
   "ARGUS_GENERATE_RESPONSE_TIME_DATA=",
   "ARGUS_GENERATE_JITTER_DATA=",
   "ARGUS_GENERATE_MAC_DATA=",
   "ARGUS_DEBUG_LEVEL=",
   "ARGUS_FILTER_OPTIMIZER=",
   "ARGUS_FILTER=",
   "ARGUS_PACKET_CAPTURE_FILE=",
   "ARGUS_PACKET_CAPTURE_ON_ERROR=",
   "ARGUS_PACKET_CAPTURE_ON_PROTO=",
   "ARGUS_MIN_SSF=",
   "ARGUS_MAX_SSF=",
   "ARGUS_COLLECTOR=",
   "ARGUS_FLOW_TYPE=",
   "ARGUS_FLOW_KEY=",
   "ARGUS_GENERATE_APPBYTE_METRIC=",
   "ARGUS_CHROOT_DIR=",
   "ARGUS_SETUSER_ID=",
   "ARGUS_SETGROUP_ID=",
   "ARGUS_GENERATE_TCP_PERF_METRIC=",
   "ARGUS_GENERATE_BIDIRECTIONAL_TIMESTAMPS=",
   "ARGUS_GENERATE_PACKET_SIZE=",
   "ARGUS_ENV=",
   "ARGUS_CAPTURE_FULL_CONTROL_DATA=",
   "ARGUS_SELF_SYNCHRONIZE=",
   "ARGUS_EVENT_DATA=",
   "ARGUS_JITTER_HISTOGRAM=",
   "ARGUS_OUTPUT_STREAM=",
   "ARGUS_KEYSTROKE=",
   "ARGUS_KEYSTROKE_CONF=",
   "ARGUS_TUNNEL_DISCOVERY=",
   "ARGUS_IP_TIMEOUT=",
   "ARGUS_TCP_TIMEOUT=",
   "ARGUS_ICMP_TIMEOUT=",
   "ARGUS_IGMP_TIMEOUT=",
   "ARGUS_FRAG_TIMEOUT=",
   "ARGUS_ARP_TIMEOUT=",
   "ARGUS_OTHER_TIMEOUT=",
   "ARGUS_TRACK_DUPLICATES=",
   "ARGUS_PCAP_BUF_SIZE=",
   "ARGUS_OS_FINGERPRINTING=",
   "ARGUS_CONTROLPLANE_PROTO=",
   "ARGUS_PCAP_DISPATCH_NUM=",
   "ARGUS_HASHTABLE_SIZE=",
   "ARGUS_GENERATE_HASH_METRICS=",
   "ARGUS_INTERFACE_SCAN_INTERVAL=",
   "ARGUS_LOG_DISPLAY_PRIORITY=",
   "ARGUS_MAR_INTERFACE_INTERVAL=",
   "ARGUS_TIMESTAMP_TYPE=",
   "ARGUS_DEDUP=",
   "ARGUS_PACKET_SIZE_HISTOGRAM=",
   "ARGUS_TUNNEL_PARSING=",
   "ARGUS_TUNNEL_INFORMATION=",
   "ARGUS_BIND_IP=",
   "ARGUS_ENCAPS_CAPTURE=",
   "ARGUS_TCP_FALLOW_TIMEOUT=",
   "ARGUS_SFLOW_MAX_EXPORTERS=",
   "ARGUS_GENERATE_CREATION_TIME=",
   "ARGUS_PRP0_HEURISTIC=",
   "ARGUS_FLOW_CACHE_MAX_FLOWS=",
   "ARGUS_NETFLOW_MAX_EXPORTERS_PER_SENDER=",
   "ARGUS_GENERATE_LOCALITY=",
   "ARGUS_INTERFACE_ADDRESS=",
   "ARGUS_NETFLOW_MAX_EXPANSION=",
   "ARGUS_NETFLOW_QUEUE_BYTES=",
   "ARGUS_MAR_INTERFACE_REPORTING="
};


#define ARGUS_INTERFACE_SCAN_INTERVAL_MAX	60

extern pcap_dumper_t *ArgusPcapOutFile;
extern char *ArgusWriteOutPacketFile;

#ifdef CYGWIN
static int
__wmic_get_uuid(char *uuidstr, size_t len)
{
   FILE *fp;
   char str[64];
   int res = -1;

   if (len < 37)
      /* need 37 bytes, including terminating null, to hold uuid string */
      return -1;

   fp = popen("/cygdrive/c/Windows/System32/Wbem/wmic.exe"
              " path win32_computersystemproduct get uuid", "r");
   if (fp == NULL) {
      fp = popen("c:/Windows/System32/Wbem/wmic.exe"
                 " path win32_computersystemproduct get uuid", "r");

      return -1;
   }

   if (fgets(str, sizeof(str), fp) == NULL)
      goto close_out;

   if (strncmp(str, "UUID", 4) == 0) {
      if (fgets(str, sizeof(str), fp) == NULL)
         goto close_out;

      if (strlen(str) >= 37) {
         strncpy(uuidstr, str, 36);
         uuidstr[36] = '\0';
         res = 0;
      }
   }

close_out:
   fclose(fp);
   return res;
}
#endif


#ifdef HAVE_MACHINE_ID
static int
__linux_get_machine_id_uuid(char *uuidstr, size_t len)
{
#if defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || defined(__APPLE__) || defined(__sun__)
   char *fptr = "/etc/machine-id";
#else
   char *fptr = "/var/lib/dbus/machine-id";
#endif

   char str[64], *sptr = str;
   int slen, res = -1;
   FILE *fp;

   if (len < 37)
      /* need 37 bytes, including terminating null, to hold uuid string */
      return -1;



   if ((fp = fopen(fptr, "r")) != NULL) {
      if (fgets(str, sizeof(str), fp) == NULL)
         goto linux_close_out;

      if (strncmp(sptr, "UUID", 4) == 0) 
         sptr += 4;

      if (sptr[strlen(sptr) - 1] == '\n') 
         sptr[strlen(sptr) - 1] = '\0';

      if ((slen = strlen(sptr)) >= 32) {
         strncpy(uuidstr, sptr, 32);
         uuidstr[33] = '\0';
         res = 0;
      }

linux_close_out:
      fclose(fp);
   }

   return res;
}
#endif

void
ArgusParseResourceFile (struct ArgusModelerStruct *model, char *file,
                        int readoffline)
{
   FILE *fd;
   char strbuf[MAXSTRLEN], *str = strbuf, *optarg;
   char result[MAXSTRLEN], *qptr = NULL;
   int i, len, done = 0, linenum = 0;
   int interfaces = 0, outputfiles = 0;

   if (file) {
      if ((fd = fopen (file, "r")) != NULL) {
         while ((fgets(strbuf, MAXSTRLEN, fd)) != NULL)  {
            /*
             * Always read each line into the start of strbuf, and reset the
             * working pointer str back to strbuf here, before any of this
             * loop body's parsing gets a chance to advance it (e.g. the
             * leading-whitespace skip below, or the ARGUS_FILTER case's
             * "str = optarg" reassignment further down). Previously str was
             * left wherever a prior iteration's parsing had advanced it to,
             * and fgets() was called with that stale, already-advanced
             * pointer as its destination -- writing up to MAXSTRLEN bytes
             * starting from partway into strbuf can write past the end of
             * the buffer, corrupting adjacent stack memory.
             */
            str = strbuf;
            done = 0;
            linenum++;
            while (*str && isspace((int)*str))
                str++;
 
            if (*str && (*str != '#') && (*str != '\n') && (*str != '!')) {

               for (i = 0; i < ARGUS_RCITEMS && !done; i++) {
                  len = (int) strlen(ArgusResourceFileStr[i]);
                  if (!(strncmp (str, ArgusResourceFileStr[i], len))) {
                     int quoted = 0;
                     optarg = &str[len];

                     if (*optarg == '\"') {
                        optarg++; 
                        if ((qptr = strchr(optarg, '"')) != NULL)
                           *qptr++ = '\0';
                        else
                           ArgusLog (LOG_ERR, "ArgusParseResourceFile(%s) string unterminated at line %d\n", file, linenum);
                        quoted = 1; 
                     }

// deal with potential embedded comments
                     if (!quoted) {
                        if (((qptr = strstr(optarg, " //")) != NULL) ||
                            ((qptr = strstr(optarg, "\t//")) != NULL))
                           *qptr++ = '\0';
                     }

                     optarg[strcspn(optarg, "\r\n")] = '\0';
                     if (!quoted) {
                        size_t n = strlen(optarg);
                        while (n && isspace((unsigned char)optarg[n-1]))
                           optarg[--n] = '\0';
                     }

                     switch (i) {
                        case ARGUS_MONITOR_ID: 
                           if (optarg && quoted) {   // Argus ID is a string.  Limit to date is 4 characters.
                              int slen = (int) strlen(optarg);
                              if (slen > 4) {
                                 optarg[4] = '\0';
                                 slen = 4;
                              }
                              setArgusID (ArgusSourceTask, optarg, slen, ARGUS_TYPE_STRING);

                           } else {
                              /* ArgusParseSourceID copies the expanded value before returning. */
                              char buf[128];
                              if (optarg && (*optarg == '`')) {
                                 char *ptr = NULL;
                                 char *tptr = strchr((optarg + 1), '`');
                                 int appendInf = 0;

                                 if (strstr(optarg, "/inf"))
                                    appendInf = 1;

                                 if (tptr != NULL) {
                                    FILE *fd;

                                    optarg++;
                                    *tptr = '\0';
                                    if (!(strcmp (optarg, "hostname"))) {
                                       if ((fd = popen("hostname", "r")) != NULL) {
                                          char *sptr;
                                          ptr = NULL;
                                          clearerr(fd);
                                          while ((ptr == NULL) && !(feof(fd)))
                                             ptr = fgets(result, MAXSTRLEN, fd);

                                          if (ptr == NULL)
                                             ArgusLog (LOG_ERR, "ArgusParseResourceFile(%s) `hostname` failed %s.\n", file, strerror(errno));
                                          pclose(fd);

                                          ptr[strlen(ptr) - 1] = '\0';
                                          if ((sptr = strstr(ptr, ".local")) != NULL) {
                                             if (strlen(sptr) == strlen(".local"))
                                                *sptr = '\0';
                                          }

                                          if (appendInf)
                                             snprintf(buf, sizeof(buf), "\"%s\"/inf",  ptr);
                                          else
                                             snprintf(buf, sizeof(buf), "\"%s\"",  ptr);

                                          optarg = buf;

                                       } else
                                          ArgusLog (LOG_ERR, "ArgusParseResourceFile(%s) System error: popen() %s\n", file, strerror(errno));
                                    } else
                                    if (!(strcmp (optarg, "hostuuid"))) {
#ifdef HAVE_GETHOSTUUID
                                       uuid_t id;
                                       struct timespec ts = {0,0};
                                       if (gethostuuid(id, &ts) == 0) {
                                          char sbuf[64];
                                          uuid_unparse(id, sbuf);

                                          if (appendInf)
                                             snprintf(buf, sizeof(buf), "%s/inf", sbuf);
                                          else
                                             snprintf(buf, sizeof(buf), "%s", sbuf);
                                          optarg = buf;
                                       } else
                                          ArgusLog (LOG_ERR, "ArgusParseResourceFile(%s) System error: gethostuuid() %s\n", file, strerror(errno));
#else
# ifdef HAVE_MACHINE_ID
                                       char uuidstr[64];

                                       bzero(uuidstr, 64);
                                       if (__linux_get_machine_id_uuid(uuidstr, 37) == 0) {
                                          if (appendInf)
                                             snprintf(buf, sizeof(buf), "%s/inf", uuidstr);
                                          else
                                             snprintf(buf, sizeof(buf), "%s", uuidstr);
                                          optarg = buf;
                                       } else {
                                          ArgusLog(LOG_ERR, "%s(%s) unable to "
                                                   "read system UUID\n",
                                                   __func__, file);
                                       }
#else
#  ifdef CYGWIN
                                       char uuidstr[64];

                                       if (__wmic_get_uuid(uuidstr, 37) == 0) {
                                          if (appendInf)
                                             snprintf(buf, sizeof(buf), "%s/inf", uuidstr);
                                          else
                                             snprintf(buf, sizeof(buf), "%s", uuidstr);
                                          optarg = buf;
                                       } else {
                                          ArgusLog(LOG_ERR, "%s(%s) unable to " "read system UUID\n", __func__, file);
                                       }
#  endif
# endif
#endif
                                     } else
                                        ArgusLog (LOG_ERR, "ArgusParseResourceFile(%s) unsupported command `%s` line %d.\n", file, optarg, linenum);
                                 } else
                                    ArgusLog (LOG_ERR, "ArgusParseResourceFile(%s) syntax error line %d\n", file, linenum);
                              }

                              ArgusParseSourceID(ArgusSourceTask, NULL, optarg);
                           }
                           break;

                        case ARGUS_MONITOR_ID_INCLUDE_INF:
                           setArgusManInf(ArgusSourceTask, optarg);
                           break;
                           
                        case ARGUS_DAEMON: 
                           if (!(strncasecmp(optarg, "yes", 3)))
                              ArgusDaemon = 1;
                           else
                              ArgusDaemon = 0;
                           break;

                        case ARGUS_ACCESS_PORT:
                           setArgusPortNum(ArgusOutputTask, ArgusConfigInteger(ArgusResourceFileStr[i], optarg, -1, 65535));
                           break;

                        case ARGUS_OUTPUT_FILE:
                        case ARGUS_OUTPUT_STREAM: {
                           char *ptr = strpbrk(optarg, " \t");
                           if (ptr) {
                              *ptr++ = '\0';
                           } else if (quoted && qptr) {
                              qptr[strcspn(qptr, "\r\n")] = '\0';
                              ptr = qptr;
                           }
                           if (ptr) {
                              while (isspace((unsigned char)*ptr))
                                 ptr++;
                              if (!*ptr || !strncmp(ptr, "//", 2))
                                 ptr = NULL;
                              else if (*ptr == '"' || *ptr == '\'') {
                                 char quote = *ptr++;
                                 char *end = strchr(ptr, quote);
                                 if (!end || end == ptr)
                                    ArgusLog(LOG_ERR, "%s:%d: invalid output filter", file, linenum);
                                 *end = '\0';
                              }
                           }
                           if (!*optarg)
                              ArgusLog(LOG_ERR, "%s:%d: missing output destination", file, linenum);
                   
                           if (!outputfiles++)
                              clearArgusWfile();
                           setArgusWfile (optarg, ptr);
                           break;
                        }

                        case ARGUS_INTERFACE:
                           if (readoffline)
                              break;

                           if (!interfaces++)
                              clearArgusDevice(ArgusSourceTask);
                           setArgusDevice (ArgusSourceTask, optarg, ARGUS_LIVE_DEVICE, 0);
                           break;

                        case ARGUS_SET_PID:
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArguspidflag  (1);
                           else
                              setArguspidflag  (0);
                           break;

                        case ARGUS_PID_PATH: {
                           free(ArgusPidPath);
                           ArgusPidPath = strdup(optarg);
                           break;
                        }

                        case ARGUS_GO_PROMISCUOUS:
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArguspflag  (ArgusSourceTask, 1);
                           else
                              setArguspflag  (ArgusSourceTask, 0);
                           break;

                        case ARGUS_FLOW_STATUS_INTERVAL:
                           setArgusFarReportInterval (model, optarg);
                           break;

                        case ARGUS_MAR_STATUS_INTERVAL:
                           setArgusMarReportInterval (ArgusOutputTask, optarg);
                           break;

                        case ARGUS_MAR_INTERFACE_INTERVAL:
                           setArgusMarInfReportInterval (ArgusOutputTask, optarg);
                           break;

                        case ARGUS_MAR_INTERFACE_REPORTING:
                           if (strcasecmp(optarg, "yes") && strcasecmp(optarg, "no"))
                              ArgusLog(LOG_ERR, "%s:%d: ARGUS_MAR_INTERFACE_REPORTING requires yes or no", file, linenum);
                           ArgusOutputTask->ArgusMarInfTransitions = !strcasecmp(optarg, "yes");
                           break;

                        case ARGUS_CAPTURE_DATA_LEN:
                           ArgusConfigureDataLength(model, optarg);
                           break;

                        case ARGUS_GENERATE_START_RECORDS: {
                           extern int ArgusGenerateStartRecords;

                           if ((!strncasecmp(optarg, "yes", 3)))
                              ArgusGenerateStartRecords++;
                           else
                              ArgusGenerateStartRecords = 0;
                           break;
                        }

                        case ARGUS_GENERATE_RESPONSE_TIME_DATA:
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusResponseStatus  (model, 1);
                           else
                              setArgusResponseStatus  (model, 0);
                           break;

                        case ARGUS_GENERATE_JITTER_DATA:
                           if (!(strncasecmp(optarg, "yes", 3))) {
#if !defined(HAVE_XDR)
                           ArgusLog (LOG_ERR, "Jitter data generation not supported\n");
#endif
                              setArgusGenerateTime  (model, 1);
                           } else
                              setArgusGenerateTime  (model, 0);
                           break;

                        case ARGUS_GENERATE_MAC_DATA:
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusmflag (model, 1);
                           else
                              setArgusmflag (model, 0);
                           break;

                        case ARGUS_PRP0_HEURISTIC:
                           model->ArgusPrp0Heuristic = !strncasecmp(optarg, "yes", 3);
                           break;

                        case ARGUS_DEBUG_LEVEL:
                           setArgusdflag (model, atoi(optarg));
                           break;
                        
                        case ARGUS_FILTER_OPTIMIZER:
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusOflag  (ArgusSourceTask, 1);
                           else
                              setArgusOflag  (ArgusSourceTask, 0);
                           break;

                        case ARGUS_FILTER: {
                           char *filter = calloc(1, MAXSTRLEN);

                           if (filter != NULL) {
                              char *ptr = filter;
                              char *ptrend = ptr + MAXSTRLEN - 1;
                              char contbuf[MAXSTRLEN];
                              str = optarg;
                              while (*str) {
                                 if (*str == '\\' && (!str[1] || str[1] == '\n' || str[1] == '\r')) {
                                    /*
                                     * Read a continuation line into its own buffer, not
                                     * into str's current position (which points somewhere
                                     * inside strbuf/optarg, not at its start) -- fgets()
                                     * writing MAXSTRLEN bytes there would overwrite past
                                     * the end of strbuf, the same class of bug as the
                                     * caller's own fgets() call above this switch.
                                     */
                                    if (fgets(contbuf, MAXSTRLEN, fd) != NULL) {
                                       linenum++;
                                       str = contbuf;
                                       str[strcspn(str, "\r\n")] = '\0';
                                       while (*str && (isspace((int)*str) && (str[1] && isspace((int)str[1]))))
                                          str++;
                                       continue;
                                    } else
                                       ArgusLog(LOG_ERR, "%s:%d: incomplete filter continuation", file, linenum);
                                 }

                                 if ((*str != '\n') && (*str != '"')) {
                                    if (ptr < ptrend)
                                       *ptr++ = *str++;
                                    else
                                       ArgusLog(LOG_ERR, "%s:%d: filter too long", file, linenum);
                                 } else
                                    str++;
                              }
                              *ptr = '\0';
                              free(ArgusSourceTask->ArgusInputFilter);
                              ArgusSourceTask->ArgusInputFilter = filter;
#ifdef ARGUSDEBUG
                           ArgusDebug (1, "ArgusParseResourceFile: ArgusFilter \"%s\" \n", ArgusSourceTask->ArgusInputFilter);
#endif 
                           }
                           break;
                        }

                        case ARGUS_PACKET_CAPTURE_FILE:
                           if (*optarg != '\0') {
                              setArgusWriteOutPacketFile (ArgusDumpTask, optarg);
                              ArgusDumpTask->ArgusDumpPacket = 1;
                           }
#ifdef ARGUSDEBUG
                           ArgusDebug (1, "ArgusParseResourceFile: ArgusPacketCaptureFile \"%s\" \n", ArgusSourceTask->ArgusWriteOutPacketFile);
#endif 
                           break;

                        case ARGUS_PACKET_CAPTURE_ON_ERROR:
                           if (!(strncasecmp(optarg, "yes", 3))) {
                              ArgusDumpTask->ArgusDumpPacketOnError = 1;
                              ArgusDumpTask->ArgusDumpPacket = 0;
                           } else {
                              ArgusDumpTask->ArgusDumpPacketOnError = 0;
                           }
#ifdef ARGUSDEBUG
                           ArgusDebug (1, "ArgusParseResourceFile: ArgusPacketCaptureOnError \"%s\" \n", optarg);
#endif
                           break;

                        case ARGUS_PACKET_CAPTURE_ON_PROTO:
                           setArgusPacketCaptureProtocols(ArgusDumpTask, optarg);
                           if (ArgusDumpTask->ppc) {
                              ArgusDumpTask->ArgusDumpPacketOnProtocol = 1;
                              ArgusDumpTask->ArgusDumpPacket = 0;
			   }
#ifdef ARGUSDEBUG
                           ArgusDebug (1, "ArgusParseResourceFile: ArgusPacketCaptureProtocols \"%s\" \n", optarg);
#endif
                           break;

                        case ARGUS_ENCAPS_CAPTURE:
                           setArgusEncapsCapture(model, optarg);
#ifdef ARGUSDEBUG
                           ArgusDebug (1, "ArgusParseResourceFile: ArgusEncapsCapture \"%s\" \n", optarg);
#endif
                           break;

                        case ARGUS_BIND_IP:
                           if (*optarg != '\0')
                              setArgusBindAddr (ArgusOutputTask, optarg);
#ifdef ARGUSDEBUG
                           ArgusDebug (1, "ArgusParseResourceFile: ArgusBindAddr \"%s\" \n", ArgusBindAddr);
#endif 
                           break;

                        case ARGUS_MIN_SSF:
                        case ARGUS_MAX_SSF: {
                           char *end;
                           errno = 0;
                           long ssf = strtol(optarg, &end, 10);
                           if (end == optarg || errno == ERANGE || ssf < 0 || ssf > INT_MAX)
                              ArgusLog(LOG_ERR, "%s:%d: invalid SASL security strength", file, linenum);
                           while (isspace((unsigned char)*end))
                              end++;
                           if (*end)
                              ArgusLog(LOG_ERR, "%s:%d: invalid SASL security strength", file, linenum);
                           if (i == ARGUS_MIN_SSF)
                              ArgusMinSsf = ssf;
                           else
                              ArgusMaxSsf = ssf;
                           break;
                        }

                        case ARGUS_SELF_SYNCHRONIZE:
                           if (!(strncasecmp(optarg, "yes", 3))) {
                              setArgusSynchronize (ArgusModel, 1);
                           } else {
                              setArgusSynchronize (ArgusModel, 0);
                           }
                           break;

                        case ARGUS_EVENT_DATA: {
                           setArgusEventDataRecord (optarg);
                           break;
                        }

                        case ARGUS_COLLECTOR:
                        case ARGUS_JITTER_HISTOGRAM:
                           ArgusLog(LOG_WARNING, "%s:%d: %.*s is reserved and ignored", file, linenum, len-1, str);
                           break;

                        case ARGUS_FLOW_TYPE:
                           if (!(strncasecmp(optarg, "Uni", 3)))
                              setArgusFlowType (model, ARGUS_UNIDIRECTIONAL);
                           else
                           if (!(strncasecmp(optarg, "Bi", 2)))
                              setArgusFlowType (model, ARGUS_BIDIRECTIONAL);
                           break;

                        case ARGUS_FLOW_KEY:
                           if (quoted) {
                              const char *tail = qptr + strspn(qptr, " \t\r\n");
                              if (*tail && (tail == qptr || strncmp(tail, "//", 2)))
                                 ArgusLog(LOG_ERR, "%s:%d: ARGUS_FLOW_KEY: unexpected text after closing quote",
                                          file, linenum);
                           }
                           model->ArgusFlowKey = ArgusConfigFlowKey(file, linenum, optarg);
                           break;

                        case ARGUS_CAPTURE_FULL_CONTROL_DATA:
                           if (!(strncasecmp(optarg, "yes", 3))) {
                              setArgusCaptureFlag (ArgusSourceTask, 1);
                              setArgusControlMonitor(ArgusModel);
                              setArgusSnapLen (ArgusSourceTask, ARGUS_MAXSNAPLEN);
                           } else {
                              setArgusCaptureFlag (ArgusSourceTask, 0);
                              model->ArgusControlMonitor = 0;
                           }
                           break;

                        case ARGUS_GENERATE_TCP_PERF_METRIC: {
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusTCPflag(model, 1);
                           else
                              setArgusTCPflag(model, 0);
                           break;
                        }

                        case ARGUS_GENERATE_BIDIRECTIONAL_TIMESTAMPS: {
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusTimeReport(model, 1);
                           else
                              setArgusTimeReport(model, 0);
                           break;
                        }

                        case ARGUS_GENERATE_APPBYTE_METRIC: {
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusAflag(model, 1);
                           else
                              setArgusAflag(model, 0);
                           break;
                        }

                        case ARGUS_GENERATE_PACKET_SIZE: {
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusGeneratePacketSize(model, 1);
                           else
                              setArgusGeneratePacketSize(model, 0);
                           break;
                        }

                        case ARGUS_PACKET_SIZE_HISTOGRAM: {
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusGeneratePacketSizeHisto(model, 1);
                           else
                              setArgusGeneratePacketSizeHisto(model, 0);
                           break;
                        }

                        case ARGUS_CHROOT_DIR: {
                           if (chroot_dir != NULL)
                              free(chroot_dir);
                           chroot_dir = strdup(optarg);
                           break;
                        }
                        case ARGUS_SETUSER_ID: {
                           struct passwd *pw;
                           if ((pw = getpwnam(optarg)) == NULL)
                              ArgusLog (LOG_ERR, "unknown user \"%s\"\n", optarg);
                           new_uid = pw->pw_uid;
                           ArgusUserGroup = pw->pw_gid;
                           endpwent();
                           break;
                        }
                        case ARGUS_SETGROUP_ID: {
                           struct group *gr;
                           if ((gr = getgrnam(optarg)) == NULL)
                               ArgusLog (LOG_ERR, "unknown group \"%s\"\n", optarg);
                           new_gid = gr->gr_gid;
                           endgrent();
                           break;
                        }
                        case ARGUS_ENV: {
                           char *val = strchr(optarg, '=');
                           if (!val || val == optarg)
                              ArgusLog(LOG_ERR, "%s:%d: ARGUS_ENV requires NAME=value", file, linenum);
                           *val++ = '\0';
                           if (setenv(optarg, val, 1))
                              ArgusLog(LOG_ERR, "%s:%d: cannot set environment: %s", file, linenum, strerror(errno));
                           break;
                        }
                        case ARGUS_KEYSTROKE: {
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusKeystroke(model, ARGUS_TCP_KEYSTROKE);
                           else 
                           if (!(strncasecmp(optarg, "tcp", 3)))
                              setArgusKeystroke(model, ARGUS_TCP_KEYSTROKE);
                           else 
                           if (!(strncasecmp(optarg, "ssh", 3)))
                              setArgusKeystroke(model, ARGUS_SSH_KEYSTROKE);
                           else 
                              setArgusKeystroke(model, 0);

                           if (getArgusKeystroke(model)) {
                              model->ArgusKeyStroke.n_min   = 23;
                              model->ArgusKeyStroke.dc_min  = 48;
                              model->ArgusKeyStroke.dc_max  = 128; 
                              model->ArgusKeyStroke.gs_max  = 3;
                              model->ArgusKeyStroke.ds_min  = 24; 
                              model->ArgusKeyStroke.ds_max  = 256; 
                              model->ArgusKeyStroke.gpc_max = 3;
                              model->ArgusKeyStroke.ic_min  = 50000; 
                              model->ArgusKeyStroke.lcs_max = 50000;
                              model->ArgusKeyStroke.icr_min = 0.892; 
                              model->ArgusKeyStroke.icr_max = 1.122;
                           }  
                           break;
                        }

                        case ARGUS_KEYSTROKE_CONF: {
                           char tokbuf[MAXSTRLEN], *ksptr = tokbuf, *kstok, *brkt;

#if defined(HAVE_STRLCPY)
                           strlcpy(tokbuf, optarg, MAXSTRLEN - 1);
#else
                           strncpy(tokbuf, optarg, MAXSTRLEN - 1);
#endif
                           while ((kstok = strtok_r(ksptr, ";", &brkt)) != NULL) {
                              setArgusKeystrokeVariable(model, kstok);
                              ksptr = NULL;
                           }
                           break;
                        }

                        case ARGUS_OS_FINGERPRINTING: {
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusOSFingerPrinting(model, 1);
                           else
                              setArgusOSFingerPrinting(model, 0);
                           break;
                        }

                        case ARGUS_CONTROLPLANE_PROTO: {
                           setArgusControlPlaneProtocols(model, optarg);
                           break;
                        }

                        case ARGUS_TUNNEL_DISCOVERY: {
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusTunnelDiscovery(model, 1);
                           else
                              setArgusTunnelDiscovery(model, 0);
                           break;
                        }
                        case ARGUS_TRACK_DUPLICATES: {
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusTrackDuplicates(model, 1);
                           else
                              setArgusTrackDuplicates(model, 0);
                           break;
                        }
                        case ARGUS_IP_TIMEOUT: {
                           setArgusIpTimeout(model, ArgusConfigInteger(ArgusResourceFileStr[i], optarg, 0, ARGUS_MAX_TIMEOUT));
                           break;
                        }
                        case ARGUS_TCP_TIMEOUT: {
                           setArgusTcpTimeout(model, ArgusConfigInteger(ArgusResourceFileStr[i], optarg, 0, ARGUS_MAX_TIMEOUT));
                           break;
                        }
                        case ARGUS_TCP_FALLOW_TIMEOUT: {
                           setArgusTcpFallowTimeout(model, ArgusConfigInteger(ArgusResourceFileStr[i], optarg, INT_MIN, INT_MAX));
                           break;
                        }
                        case ARGUS_ICMP_TIMEOUT: {
                           setArgusIcmpTimeout(model, ArgusConfigInteger(ArgusResourceFileStr[i], optarg, 0, ARGUS_MAX_TIMEOUT));
                           break;
                        }
                        case ARGUS_IGMP_TIMEOUT: {
                           setArgusIgmpTimeout(model, ArgusConfigInteger(ArgusResourceFileStr[i], optarg, 0, ARGUS_MAX_TIMEOUT));
                           break;
                        }
                        case ARGUS_FRAG_TIMEOUT: {
                           setArgusFragTimeout(model, ArgusConfigInteger(ArgusResourceFileStr[i], optarg, 0, ARGUS_MAX_TIMEOUT));
                           break;
                        }
                        case ARGUS_ARP_TIMEOUT: {
                           setArgusArpTimeout(model, ArgusConfigInteger(ArgusResourceFileStr[i], optarg, 0, ARGUS_MAX_TIMEOUT));
                           break;
                        }
                        case ARGUS_OTHER_TIMEOUT: {
                           setArgusOtherTimeout(model, ArgusConfigInteger(ArgusResourceFileStr[i], optarg, 0, ARGUS_MAX_TIMEOUT));
                           break;
                        }

                        case ARGUS_PCAP_BUF_SIZE: {
                           setArgusPcapBufSize(ArgusSourceTask, ArgusBufferSize(optarg));
                           break;
                        }
                        case ARGUS_PCAP_DISPATCH_NUM: {
                           int num = ArgusConfigInteger(ArgusResourceFileStr[i], optarg, -1, INT_MAX);
                           setArgusPcapDispatchNumber (ArgusSourceTask, num);
                           break;
                        }

                        case ARGUS_HASHTABLE_SIZE: {
                           setArgusHashTableSize(model, ArgusConfigInteger(ArgusResourceFileStr[i], optarg, 1, INT_MAX / sizeof(void *)));
                           break;
                        }
                        case ARGUS_FLOW_CACHE_MAX_FLOWS:
                        case ARGUS_NETFLOW_MAX_EXPORTERS_PER_SENDER: {
                           char *end;
                           long count;
                           int max = (i == ARGUS_FLOW_CACHE_MAX_FLOWS) ? INT_MAX : ARGUS_CISCO_TEMPLATE_SOURCE_MAX;
                           errno = 0;
                           count = strtol(optarg, &end, 10);
                           while (isspace((unsigned char)*end))
                              end++;
                           if (errno == ERANGE || count < 1 || count > max || *end != '\0')
                              ArgusLog(LOG_ERR, "%s:%d: %.*s must be an integer from 1 to %d",
                                       file, linenum, len - 1, str, max);
                           if (i == ARGUS_FLOW_CACHE_MAX_FLOWS)
                              setArgusFlowLimit((unsigned int)count);
                           else
                              model->ArgusCiscoSenderLimit = (unsigned int)count;
                           break;
                        }
                        case ARGUS_NETFLOW_MAX_EXPANSION:
                           model->ArgusCiscoExpansion = ArgusConfigInteger(ArgusResourceFileStr[i], optarg, 1, INT_MAX);
                           break;
                        case ARGUS_NETFLOW_QUEUE_BYTES:
                           model->ArgusCiscoQueueBytes = ArgusConfigInteger(ArgusResourceFileStr[i], optarg, sizeof(struct ArgusRecordStruct), INT_MAX);
                           break;
                        case ARGUS_SFLOW_MAX_EXPORTERS: {
                           setArgusSflowExporterLimit(ArgusSourceTask, ArgusConfigInteger(ArgusResourceFileStr[i], optarg, INT_MIN, INT_MAX));
                           break;
                        }
                        case ARGUS_GENERATE_LOCALITY:
                           if (strcasecmp(optarg, "yes") && strcasecmp(optarg, "no"))
                              ArgusLog(LOG_ERR, "%s:%d: ARGUS_GENERATE_LOCALITY requires yes or no", file, linenum);
                           ArgusSourceTask->ArgusGenerateLocality = !strcasecmp(optarg, "yes");
                           break;
                        case ARGUS_INTERFACE_ADDRESS:
                           if (!ArgusParseLocalAddress(ArgusSourceTask, optarg))
                              ArgusLog(LOG_ERR, "%s:%d: ARGUS_INTERFACE_ADDRESS requires source,address/prefix", file, linenum);
                           break;
                        case ARGUS_GENERATE_CREATION_TIME: {
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusCreationTime(model, 1);
                           else
                              setArgusCreationTime(model, 0);
                           break;
                        }
                        case ARGUS_GENERATE_HASH_METRICS: {
                           if (!(strncasecmp(optarg, "yes", 3)))
                              setArgusHashflag(model, 1);
                           else
                              setArgusHashflag(model, 0);
                           break;
                        }
                        case ARGUS_INTERFACE_SCAN_INTERVAL: {
                           long num;

                           num = ArgusConfigIntegerBase(ArgusResourceFileStr[i], optarg, INT_MIN, INT_MAX, 0);
                           if (num <= 0) {
                              ArgusLog(LOG_WARNING,
                                       "%s: Scan interval must be positive integer.  Using 1 second.\n",
                                       __func__);
                              num = 1;
                           } else if (num > ARGUS_INTERFACE_SCAN_INTERVAL_MAX) {
                              ArgusLog(LOG_WARNING,
                                       "%s: Limiting interface scan interval to %d\n",
                                       __func__,
                                       ARGUS_INTERFACE_SCAN_INTERVAL_MAX);
                              num = ARGUS_INTERFACE_SCAN_INTERVAL_MAX;
                           }
                           setArgusInterfaceScanInterval(ArgusSourceTask, (int) num);
                           break;
                        }
                        case ARGUS_LOG_DISPLAY_PRIORITY:
                           setArgusLogDisplayPriority(ArgusConfigInteger(ArgusResourceFileStr[i], optarg, 0, 7));
                           break;

                        case ARGUS_TIMESTAMP_TYPE:
                           setArgusTimestampType(optarg);
                           break;

                        case ARGUS_DEDUP:
                           setArgusDeDup(optarg);
                           break;

                        case ARGUS_TUNNEL_PARSING:
                           setArgusTunnelParsing(model, optarg);
                           break;

                        case ARGUS_TUNNEL_INFORMATION:
                           setArgusTunnelInformation(model, optarg);
                           break;
                     }

                     done = 1;
                     break;
                  }
               }
               if (!done)
                  ArgusLog(LOG_WARNING, "%s:%d: unknown directive %.*s", file, linenum,
                           (int)strcspn(str, "= \t\r\n"), str);
            }
         }

         if (ferror(fd))
            ArgusLog(LOG_ERR, "Cannot read configuration %s: %s", file, strerror(errno));
         fclose (fd);

      } else {
         ArgusLog(LOG_ERR, "Cannot open configuration %s: %s", file, strerror(errno));
      }
   }

#ifdef ARGUSDEBUG
   ArgusDebug (1, "ArgusParseResourceFile (%s) returning\n", file);
#endif 

}

void
clearArgusConfiguration (struct ArgusModelerStruct *model)
{
   extern int ArgusGenerateStartRecords;
   daemonflag = ArgusDaemon = 0;
   ArgusGenerateStartRecords = 0;
   ArgusMinSsf = ArgusMaxSsf = 0;
   new_uid = 0;
   new_gid = ArgusUserGroup = (gid_t)-1;
   free(chroot_dir);
   chroot_dir = NULL;
   free(ArgusPidPath);
   ArgusPidPath = NULL;
   if (ArgusEventsTask) {
      ArgusDeleteEvents(ArgusEventsTask);
      ArgusEventsTask = NULL;
   }
   setArgusLogDisplayPriority(LOG_WARNING);
   setArgusdflag(model, 0);
   setArgusManInf(ArgusSourceTask, NULL);
   setArgusPcapBufSize(ArgusSourceTask, 0);
   setArgusInterfaceScanInterval(ArgusSourceTask, 2);
   ArgusSourceTask->ArgusGenerateLocality = 0;
   ArgusFreeLocalAddresses(&ArgusSourceTask->ArgusLocalConfig);
   setArgusTimestampType("default");
   setArgusDeDup("no");
   setArgusHashTableSize(model, ARGUS_HASHTABLESIZE);
   setArgusHashflag(model, 0);
   setArgusTCPflag(model, 0);
   setArgusGeneratePacketSize(model, 0);
   setArgusGeneratePacketSizeHisto(model, 0);
   setArgusSynchronize(model, 0);
   setArgusTrackDuplicates(model, 0);
   setArgusOSFingerPrinting(model, 0);
   setArgusTunnelDiscovery(model, 0);
   setArgusTunnelParsing(model, "no");
   setArgusTunnelInformation(model, "no");
   setArgusEncapsCapture(model, "no");
   model->ArgusKeyStroke = (struct ArgusKeyStrokeConf){0};
   model->ArgusControlMonitor = 0;
   ArgusFree(model->cps);
   model->cps = NULL;
   model->ArgusIPTimeout = model->ArgusTCPTimeout = model->ArgusTCPFallowTimeout = 0;
   model->ArgusICMPTimeout = model->ArgusIGMPTimeout = model->ArgusFRAGTimeout = 0;
   model->ArgusARPTimeout = model->ArgusOtherTimeout = 0;
   setArgusFlowLimit(ARGUS_DEFAULT_FLOW_LIMIT);
   model->ArgusCiscoSenderLimit = ARGUS_DEFAULT_CISCO_SENDER_LIMIT;
   model->ArgusCiscoExpansion = ARGUS_DEFAULT_CISCO_EXPANSION;
   model->ArgusCiscoQueueBytes = ARGUS_DEFAULT_CISCO_QUEUE_BYTES;
   setArgusSflowExporterLimit(ArgusSourceTask, ARGUS_DEFAULT_SFLOW_EXPORTERS);
   setArgusCreationTime(model, 1);
   setArgusID (ArgusSourceTask, 0, 0, 0);
   clearArgusWfile ();
   clearArgusDevice (ArgusSourceTask);
   setArgusPortNum(ArgusOutputTask, 0);
   setArgusBindAddr (ArgusOutputTask, NULL);
   setArguspidflag  (0);
   setArguspflag  (ArgusSourceTask, 0);
   setArgusFarReportInterval (model, ARGUS_FARSTATUSTIMER);
   setArgusMarReportInterval (ArgusOutputTask, ARGUS_MARSTATUSTIMER);
   setArgusMarInfReportInterval(ArgusOutputTask, ARGUS_MARINTERFACETIMER);
   ArgusOutputTask->ArgusMarInfTransitions = 0;
   setArgusUserDataLen (model, 0);
   setArgusSnapLen (ArgusSourceTask, ARGUS_MINSNAPLEN);
   setArgusResponseStatus (model, 0);
   setArgusGenerateTime (model, 0);
   setArgusmflag (model, 0);
   model->ArgusPrp0Heuristic = 0;
   setArgusOflag (ArgusSourceTask, 1);
   setArgusCaptureFlag (ArgusSourceTask, 0);
   setArgusAflag(model, 0);
   setArgusTimeReport(model, 0);
   model->ArgusFlowKey = ARGUS_FLOW_KEY_CLASSIC5TUPLE;
   setArgusFlowType(model, ARGUS_BIDIRECTIONAL);

   if (ArgusDumpTask) {
      if (ArgusDumpTask->ArgusPcapOutFile != NULL) {
         pcap_dump_close(ArgusDumpTask->ArgusPcapOutFile);
         ArgusDumpTask->ArgusPcapOutFile = NULL;
      }
      free(ArgusDumpTask->ArgusWriteOutPacketFile);
      ArgusDumpTask->ArgusWriteOutPacketFile = NULL;
      setArgusPacketCaptureProtocols(ArgusDumpTask, NULL);
      ArgusDumpTask->ArgusDumpPacket = 0;
      ArgusDumpTask->ArgusDumpPacketOnProtocol = 0;
      ArgusDumpTask->ArgusDumpPacketOnError = 0;
   }

   if (ArgusSourceTask->ArgusInputFilter) {
      free(ArgusSourceTask->ArgusInputFilter);
      ArgusSourceTask->ArgusInputFilter = NULL;
   }

   setArgusPcapDispatchNumber(ArgusSourceTask, 1);

#ifdef ARGUSDEBUG
   ArgusDebug (1, "clearArgusConfiguration () returning\n");
#endif 
}

int
getArgusPortNum(struct ArgusOutputStruct *output)
{
   return(output->ArgusPortNum);
}
 
void
setArgusPortNum(struct ArgusOutputStruct *output, int value)
{
   output->ArgusPortNum = value;

#ifdef ARGUSDEBUG
   ArgusDebug (2, "setArgusPortNum(%d) returning\n", value);
#endif
}


void
clearArgusWfile(void)
{
   ArgusDeleteList (ArgusOutputTask->ArgusWfileList, ARGUS_WFILE_LIST);
   ArgusOutputTask->ArgusWfileList = NULL;
}

void
setArgusWfile(char *file, char *filter)
{
   struct ArgusWfileStruct *wfile = NULL;

   if (ArgusOutputTask->ArgusWfileList == NULL)
      ArgusOutputTask->ArgusWfileList = ArgusNewList();

   if (file) {
      if ((wfile = (struct ArgusWfileStruct *) ArgusCalloc (1, sizeof (*wfile))) != NULL) {
         wfile->filename = strdup(file);
         if (filter)
            wfile->filter = strdup(filter);
         ArgusPushFrontList(ArgusOutputTask->ArgusWfileList, (struct ArgusListRecord *) wfile, ARGUS_LOCK);

      } else
         ArgusLog (LOG_ERR, "setArgusWfile, ArgusCalloc %s\n", strerror(errno));
   } else
      ArgusLog (LOG_ERR, "setArgusWfile, file is null\n");
}

 
void
ArgusUsr1Sig (int sig)
{
#ifdef ARGUSDEBUG
   int value = 0, i;
   Argusdflag = (Argusdflag++ > 30) ? 30 : Argusdflag;
 
   if (Argusdflag == 1) {
      struct ArgusSourceStruct *src;
      
      for (i = 0; i < ARGUS_MAXINTERFACE; i++) {
         if ((src = ArgusSourceTask->srcs[i]) != NULL) {
            struct ArgusModelerStruct *model = src->ArgusModel;
             if (model && (value = getArgusKeystroke(model)) > 0) {
               ArgusDebug (0, "ArgusKeyStroke model[%d] %s: DC_MIN=%d, DC_MAX=%d, GS_MAX=%d, DS_MIN=%d, DS_MAX=%d, IC_MIN=%d, LCS_MAX=%d, GPC_MAX=%d, ICR_MIN=%f, ICR_MAX=%f\n", 
                  i, (value == ARGUS_TCP_KEYSTROKE) ? "\"tcp\"" : ((value == ARGUS_SSH_KEYSTROKE) ? "\"ssh\"" : "\"unknown\""),
                  model->ArgusKeyStroke.dc_min,
                  model->ArgusKeyStroke.dc_max,
                  model->ArgusKeyStroke.gs_max,
                  model->ArgusKeyStroke.ds_min,
                  model->ArgusKeyStroke.ds_max,
                  model->ArgusKeyStroke.ic_min,
                  model->ArgusKeyStroke.lcs_max,
                  model->ArgusKeyStroke.gpc_max,
                  model->ArgusKeyStroke.icr_min,
                  model->ArgusKeyStroke.icr_max);
            }
         }
      }
   }

   ArgusDebug (0, "ArgusUsr1Sig: debug %d enabled\n", Argusdflag);
#endif
}
 
void
ArgusUsr2Sig (int sig)
{
#ifdef ARGUSDEBUG
   Argusdflag = 0;
 
   ArgusDebug (0, "ArgusUsr2Sig: debug disabled\n");
#endif
}
 
int
getArgusControlMonitor (struct ArgusModelerStruct *model)
{
   return (model->ArgusControlMonitor);
}

void
setArgusControlMonitor (struct ArgusModelerStruct *model)
{
   model->ArgusControlMonitor++;
}


void
clearArgusEventRecord(void)
{
   ArgusDeleteList (ArgusEventsTask->ArgusEventsList, ARGUS_EVENT_LIST);
   ArgusEventsTask->ArgusEventsList = NULL;
}


/* 
   Syntax is:  "method:pathname:interval:postprocessor"
       Where:  method = [ "file" | "prog" ]
             pathname = %s
             interval = %d
             postproc = [ "compress" | "encrypt" | "none" ]
*/


void
setArgusEventDataRecord (char *ptr)
{
   struct ArgusEventRecordStruct *event = NULL;
   char *sptr = NULL, *method = NULL, *file = NULL;
   char *tok = NULL, *pp = NULL, *tptr = NULL, *saveptr = NULL;
   int ind = 0, interval = 0, elem = 0;

   if (ArgusEventsTask == NULL)
      ArgusEventsTask = ArgusNewEvents();

   if (ArgusEventsTask->ArgusEventsList == NULL)
      ArgusEventsTask->ArgusEventsList = ArgusNewList();

   if (ptr) {
      int i;

      if ((sptr = strdup(ptr)) != NULL)
         tok = strtok_r(sptr, ":", &saveptr);

      while (tok != NULL) {
         switch (ind++) {
            case 0:   
               method = strdup(tok);
               if (!((strncmp(method, "file", 4) == 0) || (strncmp(method, "prog", 4) == 0)))
                  ArgusLog (LOG_ERR, "setArgusEventDataRecord, syntax error %s\n", ptr);
               elem++;
               break;
            case 1:
               file = strdup(tok); elem++;
               break;
            case 2:
               interval = (int) strtol(tok, (char **)&tptr, 10);
               if (tptr == tok)
                  ArgusLog (LOG_ERR, "setArgusEventDataRecord, syntax error %s\n", ptr);
               i = *tptr;
               if (strlen(tptr) && (isalpha(i))) {
                  switch (*tptr) {
                     case 's': break;
                     case 'm': interval *= 60; break;
                     case 'h': interval *= 60 * 60; break;
                     case 'd': interval *= 60 * 60 * 24; break;
                     case 'w': interval *= 60 * 60 * 24 * 7; break;
                     case 'M': interval *= 60 * 60 * 24 * 30; break;
                     case 'y': interval *= 60 * 60 * 24 * 365; break;
                  }
               }
               elem++;
               break;
            case 3:
               pp = strdup(tok);
               if (!((strncmp(pp, "compress", 8) == 0) || (strncmp(pp, "compress2", 9) == 0)))
                  ArgusLog (LOG_ERR, "setArgusEventDataRecord, syntax error %s\n", ptr);
               elem++;
               break;
            default:
               ArgusLog (LOG_ERR, "setArgusEventDataRecord, syntax error %s\n", ptr);
               break;
         }
         tok = strtok_r(NULL, ":", &saveptr);
      }

      if (elem < 3)
         ArgusLog (LOG_ERR, "setArgusEventDataRecord, syntax error %s\n", ptr);

      if (sptr)
         free (sptr);
      
      if ((event = (struct ArgusEventRecordStruct *) ArgusCalloc (1, sizeof (*event))) != NULL) {
         event->entry    = strdup(ptr);
         event->method   = method;
         event->filename = file;
         event->interval = interval;
         if (pp != NULL) {
            if (!(strncmp(pp, "compress", 8)))
               event->status |= ARGUS_ZLIB_COMPRESS;
            if (!(strncmp(pp, "compress2", 9)))
               event->status |= ARGUS_ZLIB_COMPRESS2;
         }
  
         ArgusPushFrontList(ArgusEventsTask->ArgusEventsList, (struct ArgusListRecord *) event, ARGUS_LOCK);

      } else {
         /* F-8 fix: method/file are strdup'd above and normally handed off to `event` (freed
          * later via ArgusDeleteList's ARGUS_EVENT_LIST case). If ArgusCalloc fails here,
          * `event` stays NULL and that handoff never happens -- free them explicitly before
          * ArgusLog(LOG_ERR, ...) below exits, for correctness/hygiene even though the process
          * exit would otherwise reclaim them anyway. */
         if (method != NULL)
            free(method);
         if (file != NULL)
            free(file);
         ArgusLog (LOG_ERR, "setArgusEventDataRecord, ArgusCalloc %s\n", strerror(errno));
      }

      free(pp);
   } else
      ArgusLog (LOG_ERR, "setArgusEventDataRecord, event is null\n");

#ifdef ARGUSDEBUG
   ArgusDebug (2, "setArgusEventDataRecord(%s)\n", ptr);
#endif
}

void
setArgusArgv(struct ArgusSourceStruct *src, char **value)
{
   src->ArgusArgv = value;
}

void
setArgusOptind (struct ArgusSourceStruct *src, int value)
{
   src->ArgusOptind = value;
}

void
setArgusCmdBuf (struct ArgusSourceStruct *src)
{
   ArgusSourceTask->ArgusCmdBuf = ArgusCopyArgv(&src->ArgusArgv[src->ArgusOptind]);
}

char *
ArgusCopyArgv (char **argv)
{
   char **p;
   int len = 0;
   char *buf = NULL, *src, *dst;

   p = argv;
   if (*p == 0) return 0;

   while (*p) len += (int) strlen (*p++) + 1;

   if ((buf = (char *) malloc (len)) != NULL) {
      p = argv;
      dst = buf;
      while ((src = *p++) != NULL) {
         if (*src != '-') {
            while ((*dst++ = *src++) != '\0') ;
            dst[-1] = ' ';
         }
      }

      dst[-1] = '\0';
   }

#ifdef ARGUSDEBUG
   ArgusDebug (2, "ArgusCopyArgv(%p) returning %p\n", argv, buf);
#endif

   return buf;
}
