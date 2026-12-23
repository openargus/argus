/* Check configuration helpers directly, before any record serialization. */
#include <argus_config.h>
#include <argus_compat.h>
#include <ArgusModeler.h>
#include <argus.h>
#include <argus_namedb.h>
#undef NDEBUG
#include <assert.h>

static struct ArgusSourceStruct source;

extern void ArgusParseResourceFile(struct ArgusModelerStruct *, char *, int);

static void
check_scan_interval(const char *value, int expected)
{
   char path[] = "scan-interval.XXXXXX";
   int fd = mkstemp(path);
   assert(fd >= 0);
   FILE *file = fdopen(fd, "w");
   assert(file);
   fprintf(file, "ARGUS_INTERFACE_SCAN_INTERVAL=%s\n", value);
   assert(fclose(file) == 0);
   ArgusParseResourceFile(NULL, path, 0);
   unlink(path);
   assert(source.ArgusInterfaceScanInterval == expected);
}

int
main(void)
{
   /* Diagnostics must work even when the Argus allocator reports an error. */
   extern long long ArgusAllocTotal;
   long long allocations = ArgusAllocTotal;
   ArgusProgramName = "sensor-configuration-test";
   ArgusLog(LOG_WARNING, "checking allocation-independent logging");
   assert(ArgusAllocTotal == allocations);

   /* F-3: the converter stops at six octets even outside the filter lexer.
    * Run under ASan to check the allocation boundary as well as the value. */
   char address[] = "02:10:20:30:40:50:60";
   const unsigned char expected[] = {0x02, 0x10, 0x20, 0x30, 0x40, 0x50};
   unsigned char *mac = argus_ether_aton(address);
   assert(mac && !memcmp(mac, expected, sizeof(expected)));
   free(mac);
   puts("PASS: link address conversion stops at six octets");

   /* F-32: check the whole ID, including the unused union and interface bytes. */
   char id[] = "alpha";
   struct ArgusAddrStruct want = {0};
   memcpy(want.a_un.str, "alph", 4);
   setArgusID(&source, id, strlen(id), ARGUS_TYPE_STRING);
   assert(!memcmp(&source.trans.srcid, &want, sizeof(want)));
   assert(source.trans.hdr.argus_dsrvl8.len == 2);
   puts("PASS: string ID occupies exactly one word in the transport record");

   ArgusSourceTask = &source;
   check_scan_interval("0x10", 16);
   check_scan_interval("010", 8);
   check_scan_interval("10", 10);
   check_scan_interval("0", 1);
   check_scan_interval("0x40", 60);
   puts("PASS: scan intervals preserve hexadecimal, octal, decimal and range limits");

   /* F-5: the inner comma tokenizer must preserve the next space-delimited group. */
   char files[] = "a,b c,d";
   const char *names[] = {"d", "c", "b", "a"};  /* pushed at the front */
   setArgusDevice(&source, files, ARGUS_FILE_DEVICE, 0);
   assert(source.ArgusDeviceList && source.ArgusDeviceList->count == 4);
   struct ArgusListObjectStruct *item = source.ArgusDeviceList->start;
   for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
      struct ArgusDeviceStruct *device = (struct ArgusDeviceStruct *)item;
      assert(device && !strcmp(device->name, names[i]));
      item = device->nxt;
   }
   assert(!item);
   ArgusDeleteList(source.ArgusDeviceList, ARGUS_DEVICE_LIST);
   free(source.ArgusDeviceStr);
   puts("PASS: both comma-separated file groups are retained");
   return 0;
}
