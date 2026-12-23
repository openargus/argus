/* Include libc first. Renaming read on the command line also renames
 * glibc's fortified inline wrapper, which still calls the real read. */
#include <argus_compat.h>
#include <unistd.h>

extern ssize_t fixture_filter_read(int, void *, size_t);
#undef read
#define read fixture_filter_read
