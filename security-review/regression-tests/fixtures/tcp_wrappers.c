/* Verify admission before the initial MAR, using real loopback sockets. */
#include <argus_config.h>
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <argus.h>
#include <sys/un.h>
#ifdef HAVE_TCP_WRAPPER
#include <tcpd.h>
#endif
#undef NDEBUG
#include <assert.h>

static void
check_connection(struct ArgusOutputStruct *output, int listener, int allowed)
{
   struct sockaddr_storage addr;
   socklen_t len = sizeof(addr);
   struct ArgusRecordHeader header;
   assert(getsockname(listener, (struct sockaddr *)&addr, &len) == 0);
   int fd = socket(addr.ss_family, SOCK_STREAM, 0);
   assert(fd >= 0 && connect(fd, (struct sockaddr *)&addr, len) == 0);
   ArgusCheckClientStatus(output, listener);
   assert(output->ArgusClients->count == allowed);
   if (allowed) {
      struct ArgusClientData *client = (void *)ArgusPopQueue(output->ArgusClients, ARGUS_NOLOCK);
      assert(recv(fd, &header, sizeof(header), MSG_WAITALL) == sizeof(header));
      assert((header.type & 0xf0) == ARGUS_MAR);
      ArgusDeleteSocket(output, client);
      ArgusFree(client);
   } else {
      assert(recv(fd, &header, sizeof(header), 0) == 0);
   }
   close(fd);
}

static void
write_policy(const char *path, const char *rule)
{
   FILE *stream = fopen(path, "w");
   assert(stream && fputs(rule, stream) >= 0 && fclose(stream) == 0);
}

int
main(void)
{
   struct ArgusModelerStruct model = {0};
   /* An unrelated domain output must not exempt the TCP listener. */
   struct ArgusOutputStruct output = {.ArgusModel = &model, .type = ARGUS_DOMAIN_SOURCE};
   struct sockaddr_in ipv4 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
   struct sockaddr_in6 ipv6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
   struct sockaddr_un local = {.sun_family = AF_UNIX, .sun_path = "listener.sock"};
   int fd4, fd6, fd_local;
   int allow_unlisted = 1;

   alarm(15);
   assert(chdir(getenv("ARGUS_TEST_POLICY_DIR")) == 0);
#ifdef HAVE_TCP_WRAPPER
   hosts_allow_table = "hosts.allow";
   hosts_deny_table = "hosts.deny";
   allow_unlisted = 0;
#endif
   ArgusModel = &model;
   ArgusProgramName = "argus";
   output.ArgusClients = ArgusNewQueue();
   write_policy("hosts.deny", "argus: ALL\n");
   write_policy("hosts.allow", "");
   fd4 = socket(AF_INET, SOCK_STREAM, 0);
   assert(fd4 >= 0 && bind(fd4, (struct sockaddr *)&ipv4, sizeof(ipv4)) == 0);
   assert(listen(fd4, 1) == 0);
   check_connection(&output, fd4, allow_unlisted);
#ifdef HAVE_TCP_WRAPPER
   assert(output.ArgusInitMar == NULL);
#endif
   write_policy("hosts.allow", "argus: 127.0.0.1\n");
   check_connection(&output, fd4, 1);
   close(fd4);

   fd6 = socket(AF_INET6, SOCK_STREAM, 0);
   if (fd6 >= 0) {
      if (bind(fd6, (struct sockaddr *)&ipv6, sizeof(ipv6)) == 0) {
         assert(listen(fd6, 1) == 0);
         check_connection(&output, fd6, allow_unlisted);
         write_policy("hosts.allow", "argus: ALL\n");
         check_connection(&output, fd6, 1);
      }
      close(fd6);
   }
   write_policy("hosts.allow", "");
   fd_local = socket(AF_UNIX, SOCK_STREAM, 0);
   assert(fd_local >= 0 && bind(fd_local, (struct sockaddr *)&local, sizeof(local)) == 0);
   assert(listen(fd_local, 1) == 0);
   check_connection(&output, fd_local, 1);
   close(fd_local);
   ArgusDeleteQueue(output.ArgusClients);
   ArgusFree(output.ArgusInitMar);
#ifdef HAVE_TCP_WRAPPER
   puts("PASS: libwrap denies before the initial MAR, allows matching clients, and exempts Unix sockets");
#else
   puts("PASS: TCP and Unix listeners operate without libwrap");
#endif
   return 0;
}
