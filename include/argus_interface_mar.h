/* Interface observation bodies. All multibyte fields are in network order. */
#ifndef ARGUS_INTERFACE_MAR_H
#define ARGUS_INTERFACE_MAR_H

#include <stdint.h>

enum ArgusInterfaceReason {
   ARGUS_IF_INITIAL = 1, ARGUS_IF_CHANGE, ARGUS_IF_PERIODIC, ARGUS_IF_REMOVE,
   ARGUS_IF_RESYNC, ARGUS_IF_LINK_EVENT
};
enum ArgusInterfaceFlags {
   ARGUS_IF_PRESENT = 1, ARGUS_IF_ADMIN_UP = 2, ARGUS_IF_RUNNING = 4,
   ARGUS_IF_LOOPBACK = 8, ARGUS_IF_CAPTURE_OPEN = 16, ARGUS_IF_ADMIN_KNOWN = 32
};
enum ArgusInterfaceLink {
   ARGUS_IF_LINK_UNKNOWN, ARGUS_IF_LINK_DOWN, ARGUS_IF_LINK_UP
};

#define ARGUS_IF_NAME_SIZE 64
#define ARGUS_IF_MAR_ADDRESSES 16
#define ARGUS_IF_MAR_VERSION_1 1
#define ARGUS_IF_MAR_VERSION_2 2

struct ArgusInterfaceState {
   uint8_t version, reason, flags, link;
   uint32_t ifindex, mtu, run_sec, run_usec, address_total, address_offset;
   uint8_t inf[4];
};

/* Earlier, prefixed wire format: follows the full 128-byte MAR. */
struct ArgusInterfaceMarV1 {
   struct ArgusInterfaceState state;
   char name[ARGUS_IF_NAME_SIZE];
};

/* Interface-specific v5 body with the v1 MAR identity and time offsets.
 * The space occupied by ordinary MAR counters holds the OS name. Address
 * entries follow state; there is no second name or ordinary MAR prefix. */
struct ArgusInterfaceMarV2 {
   uint32_t sensor_status, cookie, reserved[2], sequence;
   uint32_t start_sec, start_usec, observed_sec, observed_usec;
   uint8_t major_version, minor_version, reserved_bytes[2];
   char name[ARGUS_IF_NAME_SIZE];
   uint32_t sensor_id[4], reserved_word;
   struct ArgusInterfaceState state;
};

struct ArgusInterfaceAddressV1 {
   uint8_t family, length, prefix, reserved; /* 1 = link, 4 = IPv4, 6 = IPv6; 255 = no prefix */
   uint32_t scope;
   uint8_t bytes[16];
};

/* Larger assignments are sent in consecutive parts of the same snapshot. */
#define ARGUS_IF_MAR_MIN (4u + sizeof(struct ArgusInterfaceMarV2))
#define ARGUS_IF_MAR_MAX (ARGUS_IF_MAR_MIN + ARGUS_IF_MAR_ADDRESSES * sizeof(struct ArgusInterfaceAddressV1))

#endif
