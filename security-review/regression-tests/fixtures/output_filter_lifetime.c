/* Install, reject and replace filters via the output command handler. */
#include <argus_config.h>
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <argus.h>
#undef NDEBUG
#include <assert.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef __has_feature
#define __has_feature(x) 0
#endif
#if __has_feature(address_sanitizer) || defined(__SANITIZE_ADDRESS__)
#include <sanitizer/asan_interface.h>
#define CHECK_RELEASED(address) assert(__asan_address_is_poisoned((void *)(address)))
#else
#define CHECK_RELEASED(address) ((void)(address))
#endif

extern int ArgusCheckClientMessage(struct ArgusOutputStruct *, struct ArgusClientData *);

static int truncate_body;
static uintptr_t partial_buffer;

/* On a normal compile, exercise short pipe reads. For one replacement,
 * return EOF after reading one byte of the body into its new allocation. */
ssize_t
fixture_filter_read(int fd, void *buffer, size_t size)
{
   if (truncate_body && size > sizeof(unsigned int)) {
      if (partial_buffer)
         return 0;
      partial_buffer = (uintptr_t)buffer;
      size = 1;
   }
   return read(fd, buffer, size > 3 ? 3 : size);
}

static int
command(struct ArgusClientData *client, int peer, const char *text, const char *expected)
{
   char reply[2];
   assert(write(peer, text, strlen(text)) == (ssize_t)strlen(text));
   int rc = ArgusCheckClientMessage(NULL, client);
   assert(recv(peer, reply, sizeof(reply), MSG_WAITALL) == sizeof(reply));
   assert(memcmp(reply, expected, sizeof(reply)) == 0);
   return rc;
}

static void
check_filter(struct ArgusClientData *client, int tcp)
{
   struct ArgusRecordStruct record = {0};
   struct ArgusFlow *flow = &record.canon.flow;
   record.hdr.type = ARGUS_FAR | ARGUS_VERSION;
   record.dsrs[ARGUS_FLOW_INDEX] = &flow->hdr;
   flow->hdr.type = ARGUS_FLOW_DSR;
   flow->hdr.subtype = ARGUS_FLOW_CLASSIC5TUPLE;
   flow->hdr.argus_dsrvl8.qual = ARGUS_TYPE_IPV4;
   flow->hdr.argus_dsrvl8.len = 5;
   assert(client->ArgusFilterInitialized == 1 && client->ArgusNFFcode.bf_len > 0);
   flow->ip_flow.ip_p = IPPROTO_TCP;
   assert(!!ArgusFilterRecord(client->ArgusNFFcode.bf_insns, &record) == tcp);
   flow->ip_flow.ip_p = IPPROTO_UDP;
   assert(!!ArgusFilterRecord(client->ArgusNFFcode.bf_insns, &record) == !tcp);
}

int
main(void)
{
   struct ArgusClientData client = {0};
   int fds[2];
   alarm(15);
   ArgusProgramName = "output-filter-test";
   assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
   client.fd = fds[0];
   client.sock = ArgusNewSocket(client.fd);
   assert(client.sock != NULL);

   assert(command(&client, fds[1], "FILTER: tcp", "OK") == 0);
   check_filter(&client, 1);
   struct nff_program first = client.ArgusNFFcode;
   assert(command(&client, fds[1], "FILTER: (", "SY") == 0);
   assert(client.ArgusNFFcode.bf_insns == first.bf_insns && client.ArgusNFFcode.bf_len == first.bf_len);
   check_filter(&client, 1);

   truncate_body = 1;
   assert(command(&client, fds[1], "FILTER: udp", "ER") == 0);
   assert(partial_buffer);
   CHECK_RELEASED(partial_buffer);
   assert(client.ArgusNFFcode.bf_insns == first.bf_insns && client.ArgusNFFcode.bf_len == first.bf_len);
   check_filter(&client, 1);
   truncate_body = 0;

   uintptr_t old = (uintptr_t)first.bf_insns;
   assert(command(&client, fds[1], "FILTER: udp", "OK") == 0);
   CHECK_RELEASED(old);
   check_filter(&client, 0);
   old = (uintptr_t)client.ArgusNFFcode.bf_insns;
   close(fds[1]);
   assert(ArgusCheckClientMessage(NULL, &client) < 0);
   ArgusDeleteSocket(NULL, &client);
   CHECK_RELEASED(old);
   assert(!client.ArgusFilterInitialized && !client.ArgusNFFcode.bf_insns && !client.ArgusNFFcode.bf_len);
   ArgusDeleteSocket(NULL, &client);

   assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
   client.fd = fds[0];
   client.sock = ArgusNewSocket(client.fd);
   assert(command(&client, fds[1], "FILTER: (", "SY") < 0);
   assert(!client.ArgusFilterInitialized && !client.ArgusNFFcode.bf_insns);
   ArgusDeleteSocket(NULL, &client);
   close(fds[1]);
   puts("PASS: output filter replacement, rejection, partial compiler reads and disconnect cleanup");
   return 0;
}
