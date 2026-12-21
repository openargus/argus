/* Small process-wide budget shared by independent source models. */
#include <argus_config.h>
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <ArgusNetflow.h>
#include <argus.h>
#undef NDEBUG
#include <assert.h>

enum { sources = 4, requests = 16, capacity = 7 };
struct source {
   struct ArgusModelerStruct model;
   struct ArgusFlowStruct *flows[requests];
};
static struct source source[sources];

static void
check_expiry_and_netflow(struct ArgusModelerStruct *model)
{
   struct ArgusSystemFlow key = {0};
   struct {
      CiscoFlowHeaderV5_t header;
      CiscoFlowEntryV5_t entries[2];
   } datagram = {0};
   struct ArgusFlowStruct *flow;
   uint64_t refused = ArgusGetFlowCacheStats().refused;
   setArgusFlowLimit(1);
   key.hdr.argus_dsrvl8.len = 1;
   model->ArgusStatusQueue = ArgusNewQueue();
   model->ArgusTimeOutQueues = ArgusNewQueue();
   model->ArgusGlobalTime.tv_sec = 100;
   model->ArgusFarReportInterval.tv_sec = 1;
   flow = ArgusNewFlow(model, &key, NULL, NULL);
   assert(flow != NULL);
   flow->timeout = 5;
   ArgusPushQueue(model->ArgusStatusQueue, &flow->qhdr, ARGUS_LOCK);
   model->ArgusGlobalTime.tv_sec++;
   ArgusQueueManager(model);
   assert(flow->qhdr.queue == model->ArgusTimeOutQueue[5]);
   assert(ArgusGetFlowCacheStats().active == 1);

   datagram.header.version = htons(5);
   datagram.header.count = htons(2);
   model->ArgusHashTableSize = 16;
   model->ArgusThisSnapEnd = (unsigned char *)(&datagram + 1);
   model->ArgusThisLength = model->ArgusSnapLength = sizeof(datagram);
   ArgusParseCiscoRecord(model, &datagram);
   assert(ArgusGetFlowCacheStats().refused == refused + 2);
   model->ArgusGlobalTime.tv_sec += 5;
   ArgusQueueManager(model);
   assert(ArgusGetFlowCacheStats().active == 0);

   long long created = model->ArgusTotalNewFlows;
   ArgusParseCiscoRecord(model, &datagram);
   assert(model->ArgusTotalNewFlows == created + 2);
   assert(ArgusGetFlowCacheStats().active == 0 && ArgusGetFlowCacheStats().refused == refused + 2);
   ArgusDeleteCiscoTemplateCache(model);

   /* Exercise the documented maximum and the defensive clamp above it. */
   for (int timeout = 65534; timeout <= 65535; timeout++) {
      flow = ArgusNewFlow(model, &key, NULL, NULL);
      assert(flow != NULL);
      flow->timeout = timeout;
      ArgusPushQueue(model->ArgusStatusQueue, &flow->qhdr, ARGUS_LOCK);
      model->ArgusGlobalTime.tv_sec++;
      ArgusQueueManager(model);
      assert(flow->timeout == 65534);
      assert(flow->qhdr.queue == model->ArgusTimeOutQueue[ARGUSTIMEOUTQS - 1]);
      model->ArgusGlobalTime = flow->qhdr.qtime;
      model->ArgusGlobalTime.tv_sec += 65533;
      ArgusQueueManager(model);
      assert(ArgusGetFlowCacheStats().active == 1);
      model->ArgusGlobalTime.tv_sec++;
      ArgusQueueManager(model);
      assert(ArgusGetFlowCacheStats().active == 0);
   }
   puts("PASS: final timeout queue retains flows for the full 65534 seconds");
   ArgusModelerCleanUp(model);
}

static void
check_output_pool(void)
{
   extern struct ArgusMemoryList *ArgusMallocList;
   static struct ArgusRecordStruct *records[20001];
   ArgusInitMallocList(sizeof(*records[0]));
   assert(ArgusMallocList->count == 20);
   for (size_t i = 0; i < 20001; i++) {
      records[i] = ArgusMallocListRecord(sizeof(*records[i]));
      assert(records[i] != NULL);
   }
   for (size_t i = 0; i < 20001; i++)
      ArgusFreeListRecord(records[i]);
   assert(ArgusMallocList->count == 20000 && ArgusMallocList->total == 20000);
   ArgusDeleteMallocList();
}

static void *
admit(void *arg)
{
   struct source *src = arg;
   struct ArgusSystemFlow key = {0};
   key.hdr.argus_dsrvl8.len = 1;
   for (int i = 0; i < requests; i++)
      src->flows[i] = ArgusNewFlow(&src->model, &key, NULL, NULL);
   return NULL;
}

int
main(void)
{
   struct ArgusFlowCacheStats stats;
   unsigned int held = 0;
   ArgusModel = &source[0].model;
   assert(ArgusGetFlowCacheStats().limit == ARGUS_DEFAULT_FLOW_LIMIT);
   setArgusFlowLimit(capacity);
#ifdef ARGUS_THREADS
   pthread_t threads[sources];
   for (int i = 0; i < sources; i++)
      assert(pthread_create(&threads[i], NULL, admit, &source[i]) == 0);
   for (int i = 0; i < sources; i++)
      assert(pthread_join(threads[i], NULL) == 0);
#else
   for (int i = 0; i < sources; i++)
      admit(&source[i]);
#endif
   stats = ArgusGetFlowCacheStats();
   assert(stats.active == capacity && stats.limit == capacity);
   assert(stats.refused == sources * requests - capacity);
   for (int i = 0; i < sources; i++) {
      for (int j = 0; j < requests; j++) {
         if (source[i].flows[j] != NULL) {
            held++;
            ArgusDeleteObject(source[i].flows[j]);
         }
      }
   }
   assert(held == capacity && ArgusGetFlowCacheStats().active == 0);
   admit(&source[0]);
   for (int i = 0; i < requests; i++) {
      assert((source[0].flows[i] != NULL) == (i < capacity));
      ArgusDeleteObject(source[0].flows[i]);
   }
   puts("PASS: all models share one flow limit and released slots can be reused");
   check_expiry_and_netflow(ArgusModel);
   puts("PASS: queue moves retain slots, expiry restores admission, and v5 records release their slots");
   ArgusModel = NULL;
   check_output_pool();
   puts("PASS: output pool starts with 20 records and retains 20000 after a burst");
   return 0;
}
