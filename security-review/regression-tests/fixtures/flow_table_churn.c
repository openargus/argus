/* Sustained ordinary traffic, not a CI timing assertion. See bench_flow_table.sh. */
#include <argus_config.h>
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <argus.h>
#include <inttypes.h>
#include <limits.h>
#include <time.h>
#undef NDEBUG
#include <assert.h>

enum { resident = 32768, batch = 128, per_window = 1048576 };
static struct ArgusSystemFlow tuples[resident];
static struct ArgusFlowStruct *live[resident];

static int
positive_setting(const char *name, int fallback)
{
   const char *value = getenv(name);
   if (!value) return fallback;
   char *end;
   long n = strtol(value, &end, 10);
   assert(*value && !*end && n > 0 && n < INT_MAX);
   return (int)n;
}

static uint64_t
cpu_ns(void)
{
   struct timespec t;
   assert(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t) == 0);
   return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

/* A permutation gives each new conversation a fresh address/port pair while
 * keeping the traffic identical between binaries and independent of the table. */
static uint32_t
mix(uint32_t x)
{
   x ^= x >> 16;
   x *= UINT32_C(0x85ebca6b);
   x ^= x >> 13;
   x *= UINT32_C(0xc2b2ae35);
   return x ^ (x >> 16);
}

static void
set_tuple(struct ArgusSystemFlow *flow, uint32_t id)
{
   uint32_t client = mix(id), server = mix(client + 1);
   uint8_t proto = (id & 4) ? IPPROTO_UDP : IPPROTO_TCP;
   uint16_t port = 16384 + (client >> 24) * 128 + (server & 127);
   flow->hdr.type = ARGUS_FLOW_DSR;
   flow->hdr.subtype = ARGUS_FLOW_CLASSIC5TUPLE;
   if (flow->hdr.argus_dsrvl8.qual == ARGUS_TYPE_IPV4) {
      flow->hdr.argus_dsrvl8.len = 5;
      flow->ip_flow.ip_src = 0x0a000000 | (client & 0xffffff);
      flow->ip_flow.ip_dst = 0xac100000 | (server & 0xffff);
      flow->ip_flow.ip_p = proto;
      flow->ip_flow.sport = port;
      flow->ip_flow.dport = 443;
   } else {
      flow->hdr.argus_dsrvl8.len = 11;
      flow->ipv6_flow.ip_src[0] = flow->ipv6_flow.ip_dst[0] = 0x20010db8;
      flow->ipv6_flow.ip_src[3] = client;
      flow->ipv6_flow.ip_dst[3] = server;
      flow->ipv6_flow.ip_p = proto;
      flow->ipv6_flow.sport = port;
      flow->ipv6_flow.dport = 443;
   }
}

static void
insert(struct ArgusModelerStruct *model, unsigned int slot, int table_only)
{
   struct ArgusSystemFlow *flow = &tuples[slot];
   struct ArgusHashStruct key;
   ArgusCreateFlowKey(model, flow, &key);
   assert(ArgusFindFlow(model, &key) == NULL);
   if (table_only) {
      ArgusAddHashEntry(model->ArgusHashTable, live[slot], &key);
   } else {
      model->ArgusThisNetworkFlowType = (flow->hdr.argus_dsrvl8.qual == ARGUS_TYPE_IPV4) ? ETHERTYPE_IP : ETHERTYPE_IPV6;
      live[slot] = ArgusNewFlow(model, flow, &key, model->ArgusStatusQueue);
      assert(live[slot] != NULL);
   }
}

int
main(void)
{
   const char *mode = getenv("BENCH_MODE");
   const char *family = getenv("BENCH_FAMILY");
   int mixed = !family || strcmp(family, "mixed") == 0;
   int all_v6 = family && strcmp(family, "ipv6") == 0;
   assert(mixed || all_v6 || strcmp(family, "ipv4") == 0);
   int table_only = !mode || strcmp(mode, "table") == 0;
   unsigned int buckets = positive_setting("BENCH_BUCKETS", 65536);
   int windows = positive_setting("BENCH_WINDOWS", 8);
   assert(table_only || strcmp(mode, "create") == 0);
   assert(buckets > 1 && buckets <= 16777216);
   struct ArgusHashTable table = { .size = buckets };
   table.array = calloc(buckets, sizeof(*table.array));
   assert(table.array);
   ArgusModel = ArgusNewModeler();
   ArgusModel->ArgusHashTable = &table;
   ArgusModel->ArgusHashTableSize = buckets;
   ArgusModel->ArgusStatusQueue = ArgusNewQueue();
   for (unsigned int slot = 0; slot < resident; slot++) {
      int ipv6 = all_v6 || (mixed && slot % 4 == 0);
      tuples[slot].hdr.argus_dsrvl8.qual = ipv6 ? ARGUS_TYPE_IPV6 : ARGUS_TYPE_IPV4;
      if (table_only) {
         live[slot] = ArgusMallocAligned(sizeof(*live[slot]), 64);
         assert(live[slot]);
      }
      set_tuple(&tuples[slot], slot);
      insert(ArgusModel, slot, table_only);
   }
   uint32_t next = resident;
   uint64_t total_inserts_ns = 0, total_hits_ns = 0;
   for (int window = 0; window <= windows; window++) {
      uint64_t inserts = 0, hits = 0;
      for (int n = 0; n < per_window; n += batch) {
         const unsigned int start = n % resident;
         unsigned int probe[batch];
         for (unsigned int i = 0; i < batch; i++) {
            unsigned int slot = start + i;
            if (table_only)
               ArgusRemoveHashEntry(&live[slot]->htblbuf);
            else
               ArgusDeleteObject(live[slot]);
            probe[i] = mix(next + 13) % resident;
            set_tuple(&tuples[slot], next++);
         }
         uint64_t t = cpu_ns();
         for (unsigned int i = 0; i < batch; i++)
            insert(ArgusModel, start + i, table_only);
         inserts += cpu_ns() - t;
         t = cpu_ns();
         for (unsigned int i = 0; i < batch; i++) {
            struct ArgusHashStruct key;
            ArgusCreateFlowKey(ArgusModel, &tuples[probe[i]], &key);
            assert(ArgusFindFlow(ArgusModel, &key) == live[probe[i]]);
         }
         hits += cpu_ns() - t;
      }
      assert(table.items == resident);
      if (window) {
         total_inserts_ns += inserts;
         total_hits_ns += hits;
         printf("%d,%d,%" PRIu64 ",%" PRIu64 "\n", window, per_window, inserts, hits);
         fflush(stdout);
      }
   }
   uint64_t samples = (uint64_t)windows * per_window;
   fprintf(stderr, "%" PRIu64 " insertions: mean %.2f ns/insert, %.2f ns/hit\n",
           samples, (double)total_inserts_ns / samples, (double)total_hits_ns / samples);
   for (unsigned int slot = 0; slot < resident; slot++) {
      if (table_only) {
         ArgusRemoveHashEntry(&live[slot]->htblbuf);
         ArgusFree(live[slot]);
      } else {
         ArgusDeleteObject(live[slot]);
      }
   }
   assert(table.items == 0 && table.bins == 0);
   ArgusDeleteQueue(ArgusModel->ArgusStatusQueue);
   ArgusFree(ArgusModel);
   free(table.array);
   return 0;
}
