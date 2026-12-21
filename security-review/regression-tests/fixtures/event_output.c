/* Retire a blocked output after the producer has released its event.
 * Use a local file and socketpair; no capture privileges or services. */
#include <argus_config.h>
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <ArgusEvents.h>
#include <argus.h>
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>

#if defined(ARGUS_THREADS)
extern struct ArgusRecordStruct *ArgusGenerateEventRecord(struct ArgusEventsStruct *,
                                                         struct ArgusEventRecordStruct *, unsigned char);
static struct ArgusSourceStruct source;
static struct ArgusModelerStruct model;
static unsigned char expected[ARGUS_MAXRECORD], actual[ARGUS_MAXRECORD];

static void
exercise(char *path, int compress, int disconnect, int program)
{
   struct ArgusEventsStruct events = {0};
   struct ArgusEventRecordStruct file = {0};
   struct ArgusOutputStruct output = {0};
   struct ArgusClientData client = {0};
   struct ArgusRecordStruct *event, *queued;
   int fd[2], capacity = 65536;
   unsigned char block[4096] = {0};
   ssize_t n;
   size_t filled = 0;

   file.method = program ? "prog" : "file";
   file.filename = program ? "printf argus-event" : path;
   file.status = compress;
   events.ArgusSrc = &source;
   events.ArgusModel = &model;
   output.ArgusModel = &model;
   assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
   assert(setsockopt(fd[1], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity)) == 0);
   assert(setsockopt(fd[0], SOL_SOCKET, SO_RCVBUF, &capacity, sizeof(capacity)) == 0);
   client.fd = fd[1];
   client.sock = ArgusNewSocket(fd[1]);
   while ((n = write(fd[1], block, sizeof(block))) > 0)
      filled += n;
   while ((n = write(fd[1], block, 1)) > 0)
      filled += n;
   assert(filled && errno == EAGAIN);
   event = ArgusGenerateEventRecord(&events, &file, ARGUS_STATUS);
   assert(event && event->dsrs[ARGUS_SRCUSERDATA_INDEX]);
   struct ArgusRecord *wire = ArgusGenerateRecord(&model, event, 0, (void *)expected);
   size_t size = wire->hdr.len * 4U;
   assert(size > 32 && size <= sizeof(expected));
   assert(ArgusWriteSocket(&output, &client, event) == 0);
   assert(ArgusWriteSocket(&output, &client, event) == 0);
   queued = (void *)client.sock->ArgusSocketList->start;
   assert(client.sock->rec && queued);
   assert(queued->dsrs[ARGUS_SRCUSERDATA_INDEX] != event->dsrs[ARGUS_SRCUSERDATA_INDEX]);
   assert(queued->dsrs[ARGUS_SRCUSERDATA_INDEX] != client.sock->rec->dsrs[ARGUS_SRCUSERDATA_INDEX]);
   assert(queued->dsrs[ARGUS_TRANSPORT_INDEX] != event->dsrs[ARGUS_TRANSPORT_INDEX]);
   assert(queued->dsrs[ARGUS_TIME_INDEX] != event->dsrs[ARGUS_TIME_INDEX]);
   ArgusFreeListRecord(event);
   wire = ArgusGenerateRecord(&model, queued, 0, (void *)actual);
   assert(wire->hdr.len * 4U == size && !memcmp(actual, expected, size));
#if defined(_LITTLE_ENDIAN)
   ArgusHtoN((void *)expected);
#endif
    if (disconnect) {
      close(fd[0]);
   } else {
      while (filled) {
         n = read(fd[0], block, sizeof(block));
         assert(n > 0 && (size_t)n <= filled);
         filled -= n;
      }
   }
   ArgusDeleteSocket(&output, &client);
    if (!disconnect) {
      size_t bytes = 0;
       while ((n = read(fd[0], block, sizeof(block))) > 0) {
          for (ssize_t i = 0; i < n; i++)
             assert(block[i] == expected[(bytes + i) % size]);
          bytes += n;
       }
      assert(n == 0 && bytes == 2 * size);
      close(fd[0]);
    }
}

static void
check_closed_peer(char *path)
{
   struct ArgusEventsStruct events = {.ArgusSrc = &source, .ArgusModel = &model};
   struct ArgusEventRecordStruct file = {.method = "file", .filename = path};
   struct ArgusOutputStruct output = {.ArgusModel = &model};
   struct ArgusClientData client = {0};
   int fd[2];

   assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
   close(fd[0]);
   client.fd = fd[1];
   client.sock = ArgusNewSocket(client.fd);
   struct ArgusRecordStruct *event = ArgusGenerateEventRecord(&events, &file, ARGUS_STATUS);
   assert(event && ArgusWriteSocket(&output, &client, event) < 0);
   assert(!client.sock->rec && ArgusListEmpty(client.sock->ArgusSocketList));
   ArgusDeleteSocket(&output, &client);
   assert(ArgusGenerateRecord(&model, event, 0, (void *)actual));
   ArgusFreeListRecord(event);
}
#endif

int
main(void)
{
#if defined(ARGUS_THREADS)
   char path[] = "event-output.XXXXXX";
   unsigned int before_buffers, before_bytes, after_buffers, after_bytes;
   int fd = mkstemp(path);
   assert(fd >= 0);
   alarm(12);
   signal(SIGPIPE, SIG_IGN);
   for (int i = 0; i < 257; i++)
      assert(write(fd, "test1234", 8) == 8);
   close(fd);
   ArgusModel = &model;
   model.ArgusSrc = &source;
   source.ArgusModel = &model;
   setArgusID(&source, "test", 4, ARGUS_TYPE_STRING);
   ArgusGetAllocationStats(&before_buffers, &before_bytes);
    ArgusInitMallocList(sizeof(struct ArgusRecordStruct));
    check_closed_peer(path);
    for (int prog = 0; prog <= 1; prog++) {
       for (int drop = 0; drop <= 1; drop++) {
          exercise(path, 0, drop, prog);
#if defined(HAVE_ZLIB_H)
          exercise(path, ARGUS_ZLIB_COMPRESS, drop, prog);
#endif
       }
   }
   ArgusDeleteMallocList();
   ArgusGetAllocationStats(&after_buffers, &after_bytes);
   assert(after_buffers == before_buffers);
#if defined(ARGUSMEMDEBUG)
   assert(after_bytes == before_bytes);
#endif
   unlink(path);
   puts("PASS: blocked event outputs own independent records on recovery and disconnect");
#endif
   return 0;
}
