#ifndef __XDP_COLLECTOR_H
#define __XDP_COLLECTOR_H

#include <linux/types.h>

/*
 * Version 2 event ABI shared by the BPF program and Go userspace.
 * Addresses are stored in network byte order in 16-byte slots. IPv4 uses
 * the first four bytes; the remaining bytes are zero. The Go side must be
 * updated before this event can be consumed by the current application.
 */
#define PACKET_EVENT_ABI_VERSION 2

#define PACKET_EVENT_TYPE_IP    1
#define PACKET_EVENT_TYPE_ARP   2
#define PACKET_EVENT_TYPE_OTHER 3

#define PACKET_PROTOCOL_KIND_IPPROTO 1
#define PACKET_PROTOCOL_KIND_ETHERTYPE 2

struct packet_event {
    __u64 timestamp_ns;       /* monotonic kernel timestamp */
    __u8  src_addr[16];       /* IPv4 in first 4 bytes, or full IPv6 */
    __u8  dst_addr[16];
    __u16 tcp_src_port;
    __u16 tcp_dst_port;
    __u16 udp_src_port;
    __u16 udp_dst_port;
    __u16 protocol;           /* IP protocol/IPv6 next-header or EtherType */
    __u16 pkt_len;
    __u32 ifindex;
    __u16 vlan_id;
    __u8  vlan_tag_count;
    __u8  address_family;     /* 0=none, 4=IPv4, 6=IPv6 */
    __u8  event_type;
    __u8  protocol_kind;
    __u8  reserved[2];
};

#endif
