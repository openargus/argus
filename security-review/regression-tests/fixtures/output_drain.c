/* Force the last management record to wait for space in a full pipe. */
#include <argus_config.h>
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <argus.h>
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <unistd.h>

int
main(void)
{
   struct ArgusOutputStruct output = {0};
   struct ArgusClientData client = {0};
   struct ArgusRecordStruct record = {0};
   unsigned char buf[4096] = {0};
   int fd[2];
   ssize_t n;
   size_t filled = 0;

   alarm(10);
   assert(pipe(fd) == 0);
   client.fd = fd[1];
   client.sock = ArgusNewSocket(client.fd);
   assert(client.sock);
   while ((n = write(fd[1], buf, sizeof(buf))) > 0)
      filled += n;
   while ((n = write(fd[1], buf, 1)) > 0)
      filled += n;
   assert(filled && errno == EAGAIN);

   record.hdr.type = ARGUS_MAR | ARGUS_VERSION;
   record.hdr.cause = ARGUS_STOP;
   record.hdr.len = 1 + sizeof(struct ArgusMarStruct) / 4;
   assert(ArgusWriteSocket(&output, &client, &record) == 0);
   assert(client.sock->rec && ArgusListEmpty(client.sock->ArgusSocketList));
   while (filled) {
      n = read(fd[0], buf, sizeof(buf));
      assert(n > 0 && (size_t)n <= filled);
      filled -= n;
   }
   ArgusDeleteSocket(&output, &client);
   assert(read(fd[0], buf, sizeof(buf)) == 4 * record.hdr.len);
   assert(buf[0] == record.hdr.type && buf[1] == ARGUS_STOP);
   assert(read(fd[0], buf, sizeof(buf)) == 0);
   close(fd[0]);
   ArgusDeleteMallocList();
   puts("PASS: pending STOP survives a full output pipe with an empty record queue");
   return 0;
}
