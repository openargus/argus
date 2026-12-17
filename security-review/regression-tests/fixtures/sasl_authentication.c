/* Exercise the real server handshake without relying on system accounts. */
#include "argus_config.h"
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <argus.h>
#include <sasl/saslutil.h>
#undef NDEBUG
#include <assert.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

extern int ArgusCheckClientMessage(struct ArgusOutputStruct *, struct ArgusClientData *);

static int
check_password(sasl_conn_t *conn, void *ctx, const char *user, const char *password,
               unsigned len, struct propctx *props)
{
   return !strcmp(user, "tester") && len == 4 && !memcmp(password, "test", 4)
          ? SASL_OK : SASL_BADAUTH;
}

static void
send_field(FILE *out, const char *value, unsigned length)
{
   char encoded[128];
   unsigned used;
   assert(sasl_encode64(value, length, encoded, sizeof(encoded), &used) == SASL_OK);
   assert(fprintf(out, "C: %s\n", encoded) >= 0);
}

static void
check_handshake(struct ArgusOutputStruct *output, int listener, const char *mechanism,
                const char *response, int length, int initial, int expect_ok)
{
   struct sockaddr_in addr;
   socklen_t addrlen = sizeof(addr);
   int fd = socket(AF_INET, SOCK_STREAM, 0);
   FILE *out;
   assert(fd >= 0 && getsockname(listener, (struct sockaddr *)&addr, &addrlen) == 0);
   assert(connect(fd, (struct sockaddr *)&addr, addrlen) == 0);
   out = fdopen(fd, "w");
   assert(out != NULL);
   if (mechanism != NULL) {
      send_field(out, mechanism, strlen(mechanism));
      send_field(out, initial ? "Y" : "N", 1);
      if (response != NULL)
         send_field(out, response, length);
   }
   if (expect_ok)
      assert(fputs("START: ", out) >= 0);
   assert(fflush(out) == 0);
   assert(shutdown(fd, SHUT_WR) == 0);
   ArgusCheckClientStatus(output, listener);
   assert(output->ArgusClients->count == expect_ok);
   if (expect_ok) {
      struct ArgusClientData *client = (void *)ArgusPopQueue(output->ArgusClients, ARGUS_NOLOCK);
      struct ArgusRecordStruct record = {0};
      record.hdr.type = ARGUS_FAR | ARGUS_VERSION;
      assert(ArgusCheckClientMessage(output, client) == 0 && client->ArgusClientStart == 1);
      assert(ArgusWriteSocket(output, client, &record) == sizeof(record.hdr));
      ArgusDeleteSocket(output, client);
      ArgusFree(client);
   }
   fclose(out);
}

int
main(void)
{
   sasl_callback_t callbacks[] = {
      { SASL_CB_SERVER_USERDB_CHECKPASS, (int (*)(void))check_password, NULL },
      { SASL_CB_LIST_END, NULL, NULL }
   };
   const char good[] = "\0tester\0test", bad[] = "\0tester\0wrong";
   struct ArgusModelerStruct model = {0};
   struct ArgusOutputStruct output = {.ArgusModel = &model};
   struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
   int listener = socket(AF_INET, SOCK_STREAM, 0);
   alarm(10);
   assert(listener >= 0 && bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == 0);
   assert(listen(listener, 1) == 0);
   ArgusModel = &model;
   output.ArgusClients = ArgusNewQueue();
   ArgusMaxSsf = 128;
   ArgusProgramName = "argus-sasl-test";
   assert(sasl_server_init(callbacks, "argus-test") == SASL_OK);
   for (int initial = 0; initial <= 1; initial++) {
      check_handshake(&output, listener, "PLAIN", good, sizeof(good) - 1, initial, 1);
      check_handshake(&output, listener, "PLAIN", bad, sizeof(bad) - 1, initial, 0);
      check_handshake(&output, listener, "PLAIN", NULL, 0, initial, 0);
   }
   check_handshake(&output, listener, "NO-SUCH-MECHANISM", good, sizeof(good) - 1, 1, 0);
   check_handshake(&output, listener, NULL, NULL, 0, 0, 0);
   close(listener);
   ArgusFree(output.ArgusInitMar);
   ArgusDeleteQueue(output.ArgusClients);
   sasl_done();
   puts("PASS: SASL accepts the test credential and rejects failed and incomplete exchanges");
   return 0;
}
