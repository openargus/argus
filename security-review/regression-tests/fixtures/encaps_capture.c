/* F-41: exercise the real list-record handoff and retry copy in a fixed order. */
#include <argus_config.h>
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <argus.h>
#undef NDEBUG
#include <assert.h>

static struct ArgusModelerStruct model;
static struct ArgusSourceStruct source;
static struct ArgusDeviceStruct device;
static unsigned char headers[2][14] = {
   {2,0,0,0,0,1, 2,0,0,0,0,2, 8,0},
   {2,0,0,0,0,2, 2,0,0,0,0,1, 8,0}
};

static void
check_record(struct ArgusRecordStruct *record)
{
   struct ArgusEncapsStruct *enc = &record->canon.encaps;
   struct ArgusRecord wire = {0};
   assert(record->dsrs[ARGUS_ENCAPS_INDEX] == &enc->hdr);
   assert(enc->slen == 14 && enc->dlen == 14);
   assert(enc->sbuf && enc->dbuf);
   assert(!memcmp(enc->sbuf, headers[0], 14) && !memcmp(enc->dbuf, headers[1], 14));

   /* Serialize just this DSR. Each 14-byte header occupies four zero-padded words. */
   struct ArgusRecordStruct only = {0};
   only.hdr = record->hdr;
   only.dsrindex = 1U << ARGUS_ENCAPS_INDEX;
   only.dsrs[ARGUS_ENCAPS_INDEX] = &enc->hdr;
   assert(ArgusGenerateRecord(&model, &only, ARGUS_STOP, &wire) == &wire);
   assert(wire.hdr.len == 1 + 4 + 4 + 4);
   const unsigned char *p = (const unsigned char *)&wire.ar_un.far;
   assert(p[0] == ARGUS_ENCAPS_DSR && p[3] == 12);
   for (int i = 0; i < 2; i++) {
      p += 16;
      assert(!memcmp(p, headers[i], 14) && p[14] == 0 && p[15] == 0);
   }
}

int
main(void)
{
   struct ArgusSystemFlow key = {0};
   key.hdr.argus_dsrvl8.len = 1;
   ArgusModel = &model;
   model.ArgusSrc = &source;
   source.ArgusInterface[0].ArgusDevice = &device;
   model.ArgusThisFlow = &key;
   model.ArgusGlobalTime.tv_sec = 100;
   model.ArgusThisEncaps = ARGUS_ENCAPS_ETHER;
   model.ArgusThisEncapsLength = sizeof(headers[0]);
   model.ArgusEncapsCapture = 1;
   ArgusInitMallocList(sizeof(struct ArgusRecordStruct));

   /* Exercise both first-observation and subsequent-observation allocations. */
   for (int first = 0; first < 2; first++) {
      model.state = 0;
      struct ArgusFlowStruct *flow = ArgusNewFlow(&model, &key, NULL, NULL);
      assert(flow);
      for (int i = 0; i < 2; i++) {
         model.state = (first ^ i) ? ARGUS_DIRECTION : 0;
         model.ArgusThisPacket = headers[first ^ i];
         ArgusUpdateBasicFlow(&model, flow, i ? ARGUS_STATUS : ARGUS_START);
      }
      struct ArgusRecordStruct *out = ArgusGenerateListRecord(&model, flow, ARGUS_STOP);
      assert(out && !flow->canon.encaps.sbuf && !flow->canon.encaps.dbuf);
      ArgusDeleteObject(flow);
      check_record(out);
      struct ArgusRecordStruct *retry = ArgusCopyRecordStruct(out);
      assert(retry && retry->canon.encaps.sbuf != out->canon.encaps.sbuf);
      assert(retry->canon.encaps.dbuf != out->canon.encaps.dbuf);
      ArgusFreeListRecord(out);
      check_record(retry);
      ArgusFreeListRecord(retry);
   }
   ArgusDeleteMallocList();
   puts("PASS: encapsulation padding, list-record ownership and independent retry copies");
   return 0;
}
