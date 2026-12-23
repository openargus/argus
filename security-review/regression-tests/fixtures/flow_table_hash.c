/* Exercise the actual sensor key builder, table operations and optional DSR. */
#include <argus_config.h>
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <argus.h>
#include <inttypes.h>
#undef NDEBUG
#include <assert.h>

static void
check_aes_vector(struct ArgusModelerStruct *model)
{
   /* FIPS 197 AES-128 example, truncated to the table's 64-bit hash. */
   struct ArgusSystemFlow flow = {0};
   struct ArgusHashStruct key;
   uint64_t secret[4] = {0};
   unsigned char *aes_key = (unsigned char *)&secret[2];
   unsigned char *message = (unsigned char *)&flow.flow_un;
   for (int i = 0; i < 16; i++) {
      aes_key[i] = i;
      message[i] = i * 0x11;
   }
   ArgusInitFlowHash(model, secret);
   if (model->ArgusUseAesHash) {
      flow.hdr.argus_dsrvl8.len = 5;
      ArgusCreateFlowKey(model, &flow, &key);
      assert(key.table_hash == UINT64_C(0x30047b6ad8e0c469));
      /* A VLAN suffix can produce the same final four-word lookup key. */
      memset(message + 12, 0, 4);
      ArgusCreateFlowKey(model, &flow, &key);
      uint64_t expected = key.table_hash;
      flow.hdr.argus_dsrvl8.len--;
      model->ArgusFlowKey |= ARGUS_FLOW_KEY_VLAN;
      ArgusCreateFlowKey(model, &flow, &key);
      assert(key.table_hash == expected);
      model->ArgusFlowKey &= ~ARGUS_FLOW_KEY_VLAN;
   }
}

static void
check_hash_and_metrics(struct ArgusModelerStruct *model, struct ArgusSystemFlow *flow)
{
   /* SipHash-2-4 reference vectors for 4, 8, 12 and 16 bytes (00, 01, ...). */
   const uint64_t expected[] = { UINT64_C(0xcf2794e0277187b7), UINT64_C(0x93f5f5799a932462),
                                 UINT64_C(0x751e8fbc860ee5fb), UINT64_C(0x3f2acc7f57c29bdb) };
   const unsigned int words[] = { 0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c };
   struct ArgusHashStruct key;
   struct ArgusFlowStruct record = {0};
   memcpy(&flow->flow_un, words, sizeof(words));
   for (unsigned int i = 0; i < 4; i++) {
      flow->hdr.argus_dsrvl8.len = i + 2;
      ArgusCreateFlowKey(model, flow, &key);
      assert(key.len == i + 1 && key.table_hash == expected[i]);
   }

   flow->hdr.argus_dsrvl8.len = 4;
   model->hstruct = &key;
   record.dsrs[ARGUS_TRANSPORT_INDEX] = &record.canon.trans.hdr;
   ArgusCreateFlowKey(model, flow, &key);
   ArgusUpdateBasicFlow(model, &record, ARGUS_STATUS);
   assert(record.dsrs[ARGUS_FLOW_HASH_INDEX] == NULL);
   setArgusHashflag(model, 1);
   for (int i = 0; i < 2; i++) {
      ArgusCreateFlowKey(model, flow, &key);
      assert((key.table_hash == expected[2]) == (i == 0));
      ArgusUpdateBasicFlow(model, &record, ARGUS_STATUS);
      assert(record.dsrs[ARGUS_FLOW_HASH_INDEX] == &record.canon.hash.hdr);
      assert(record.canon.hash.hash == 0x0f010c00 && record.canon.hash.ind == 16);
      record.dsrs[ARGUS_FLOW_HASH_INDEX] = NULL;
      model->ArgusFlowHashInit = ArgusSipInit(1, 2);
   }
   model->hstruct = NULL;
}

static void
check_key_fields(struct ArgusModelerStruct *model, struct ArgusSystemFlow *flow)
{
   struct ether_header eth = {0};
   struct ArgusHashStruct key, changed;
   model->ArgusFlowKey |= ARGUS_FLOW_KEY_VLAN | ARGUS_FLOW_KEY_LOCAL_MPLS | ARGUS_FLOW_KEY_LAYER_2;
   model->ArgusThisEpHdr = &eth;
   model->ArgusThisPacket8021QEncaps = 0xe00a;
   model->ArgusThisMplsLabel = 42;
   ArgusCreateFlowKey(model, flow, &key);
   assert(key.len == 9 && key.key[3] == 10 && key.key[4] == 42);
   eth.ether_type = htons(0x0800);
   ArgusCreateFlowKey(model, flow, &changed);
   assert(key.table_hash != changed.table_hash);
   key = changed;
   model->ArgusThisMplsLabel++;
   ArgusCreateFlowKey(model, flow, &changed);
   assert(key.table_hash != changed.table_hash);
   key = changed;
   model->ArgusThisPacket8021QEncaps++;
   ArgusCreateFlowKey(model, flow, &changed);
   assert(key.table_hash != changed.table_hash);
   model->ArgusThisEpHdr = NULL;
}

static void
check_table(struct ArgusModelerStruct *model, struct ArgusSystemFlow *flow)
{
   enum { buckets = 64, entries = 256 };
   struct ArgusHashTableHeader *array[buckets] = {0};
   struct ArgusHashTable table = { .size = buckets, .array = array };
   static struct ArgusFlowStruct objects[entries];
   struct ArgusHashStruct key;
   model->ArgusHashTable = &table;
   for (int i = 0; i < entries; i++) {
      flow->ip_flow.ip_src = i;
      ArgusCreateFlowKey(model, flow, &key);
      assert(key.bucket < buckets && ArgusFindFlow(model, &key) == NULL);
      ArgusAddHashEntry(&table, &objects[i], &key);
   }
   assert(table.items == entries && table.bins > buckets * 3 / 4);
   for (int i = 0; i < entries; i++) {
      flow->ip_flow.ip_src = i;
      ArgusCreateFlowKey(model, flow, &key);
      assert(ArgusFindFlow(model, &key) == &objects[i]);
      /* Even if a hash and bucket match, every key word must match too. */
      key.key[key.len - 1] ^= 1;
      assert(ArgusFindFlow(model, &key) == NULL);
      ArgusRemoveHashEntry(&objects[i].htblbuf);
      assert(ArgusFindFlow(model, &objects[i].htblbuf.hstruct) == NULL);
   }
   assert(table.items == 0 && table.bins == 0);
   model->ArgusHashTable = NULL;
}

int
main(int argc, char **argv)
{
   struct ArgusSystemFlow flow = {0};
   struct ArgusModelerStruct *root = ArgusNewModeler();
   if (argc == 2 && strcmp(argv[1], "--startup-hash") == 0) {
      struct ArgusHashStruct key;
      flow.hdr.argus_dsrvl8.len = 5;
      ArgusCreateFlowKey(root, &flow, &key);
      printf("%" PRIx64 "\n", key.table_hash);
      ArgusFree(root);
      return 0;
   }
   check_aes_vector(root);
   root->ArgusUseAesHash = 0;
   root->ArgusFlowHashInit = ArgusSipInit(UINT64_C(0x0706050403020100), UINT64_C(0x0f0e0d0c0b0a0908));
   root->ArgusHashTableSize = 64;
   struct ArgusModelerStruct *model = ArgusCloneModeler(root);
   check_hash_and_metrics(model, &flow);
   check_key_fields(model, &flow);
   check_table(model, &flow);
   ArgusFree(model);
   ArgusFree(root);
   puts("PASS: flow table hashing, lookup, removal and legacy hash metrics");
   return 0;
}
