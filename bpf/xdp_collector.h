#ifndef __XDP_COLLECTOR_H
#define __XDP_COLLECTOR_H

#include <linux/types.h>

/* Fixed 32-byte event shared with internal/processor. */
struct packet_event {
  __u64 timestamp_ns;
  __u32 src_ip;
  __u32 dst_ip;
  __u16 src_port;
  __u16 dst_port;
  __u8 protocol;
  __u8 pad0;
  __u16 pkt_len;
  __u32 ifindex;
  __u16 vlan_id;
  __u8 vlan_tag_count;
  __u8 pad;
};

#endif