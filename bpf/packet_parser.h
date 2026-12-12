#ifndef __PACKET_PARSER_H
#define __PACKET_PARSER_H
#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include "xdp_collector.h"
#ifndef ETH_P_TEB
#define ETH_P_TEB 0x6558
#endif
#define MAX_VLAN_TAGS 2
#define MAX_IPV6_EXT_HEADERS 2 // was set to 6
#define INLINE static __inline__ __attribute__((always_inline))
struct vlan_hdr {
    __be16 tci;
    __be16 encapsulated_proto;
};

struct gre_base_hdr {
    __be16 flags;
    __be16 protocol;
};

struct packet_ipv6_frag_hdr {
    __u8 nexthdr;
    __u8 reserved;
    __be16 frag_off;
    __be32 identification;
};

struct parsed_packet {
    __u8 src_addr[16];
    __u8 dst_addr[16];
    __u16 tcp_src_port;
    __u16 tcp_dst_port;
    __u16 udp_src_port;
    __u16 udp_dst_port;
    __u16 protocol;
    __u16 pkt_len;
    __u16 vlan_id;
    __u8 vlan_tag_count;
    __u8 address_family;
    __u8 event_type;
    __u8 protocol_kind;
    __u8 valid;
    __u8 fragmented; /* parser-only state; not part of packet_event ABI */
};

/* All logical limits are scalar lengths, never packet pointers. */
#define HAS(p,n) ((p) + (n) <= end)
INLINE __u32 read16(const __u8 *p)
{
    return ((__u32)p[0] << 8) | p[1];
}
INLINE int is_vlan(__u32 t)
{
    return t == ETH_P_8021Q || t == ETH_P_8021AD;
}
INLINE int is_ext(__u32 n)
{
    return n == 0 || n == 43 || n == 44 || n == 51 || n == 60 || n == 135;
}
INLINE int parse_packet(void *data, void *data_end, struct parsed_packet *out)
{
    __u8 *p = data, *end = data_end;
    __u32 remaining = (__u64)(end - p);
    __u32 type = 0, next = 0, len = 0, hlen = 0;
    __u8 fragmented = 0;
    int inner = 0;
    if (remaining < 14 || !HAS(p,14)) return 0;
    type = read16(p+12); p += 14; remaining -= 14;
#pragma clang loop unroll(disable)
    for (int i=0; i<MAX_VLAN_TAGS; i++) {
        if (!is_vlan(type)) break;
        if (remaining < 4 || !HAS(p,4)) return 0;
        out->vlan_id = read16(p) & 4095;
        out->vlan_tag_count++;
        type = read16(p+2); p += 4; remaining -= 4;
    }
    if (is_vlan(type)) return 0;
    /* At most one GRE decapsulation; both passes share IP parsing. */
#pragma clang loop unroll(disable)
    for (int pass=0; pass<2; pass++) {
        fragmented = 0;
        if (type == ETH_P_IP) {
            if (remaining < 20 || !HAS(p,20)) return 0;
            if ((p[0] >> 4) != 4) return 0;
            hlen = (p[0] & 15) * 4;
            len = read16(p+2);
            if (hlen < 20 || len < hlen || len > remaining || !HAS(p,len)) return 0;
            next = p[9]; fragmented = (read16(p+6) & 0x3fff) != 0;
            out->address_family = 4;
            __builtin_memcpy(out->src_addr,p+12,4);
            __builtin_memcpy(out->dst_addr,p+16,4);
            out->valid = PACKET_VALID_ADDR | PACKET_VALID_PROTO;
            out->pkt_len = len;
            p += hlen; remaining = len-hlen;
        } else if (type == ETH_P_IPV6) {
            if (remaining < 40 || !HAS(p,40)) return 0;
            if ((p[0] >> 4) != 6) return 0;
            len = read16(p+4);
            if (len > remaining-40 || !HAS(p,40+len)) return 0;
            next = p[6]; out->address_family = 6;
            out->valid = PACKET_VALID_PROTO;
            if (inner) {
                __builtin_memcpy(out->src_addr,p+8,16);
                __builtin_memcpy(out->dst_addr,p+24,16);
                out->valid |= PACKET_VALID_ADDR;
            }
            out->pkt_len = len > 65495 ? 65535 : len+40;
            p += 40; remaining = len;
#pragma clang loop unroll(disable)
            for (int i=0; i<MAX_IPV6_EXT_HEADERS; i++) {
                if (!is_ext(next)) break;
                if (remaining < 8 || !HAS(p,8)) return 0;
                __u32 old = next; next = p[0];
                if (old == 44) {
                    __u32 frag = read16(p+2);
                    fragmented |= (frag & 0xfff9) != 0;
                    p += 8; remaining -= 8;
                    if (frag & 0xfff8) break;
                    continue;
                }
                hlen = old == 51 ? ((__u32)p[1]+2)*4 : ((__u32)p[1]+1)*8;
                if (old == 51 && hlen < 12) return 0;
                if (hlen > remaining || !HAS(p,hlen)) return 0;
                p += hlen; remaining -= hlen;
            }
            if (is_ext(next)) return 0;
        } else if (type == ETH_P_ARP) {
            if (remaining < 28 || !HAS(p,28)) return 0;
            if (read16(p)!=1 || read16(p+2)!=ETH_P_IP || p[4]!=6 || p[5]!=4) return 0;
            out->event_type=PACKET_EVENT_TYPE_ARP; out->pkt_len=28;
            return 1;
        } else {
            if (!inner) return 0;
            out->event_type=PACKET_EVENT_TYPE_OTHER;
            out->protocol=type; out->protocol_kind=PACKET_PROTOCOL_KIND_ETHERTYPE;
            out->valid=PACKET_VALID_PROTO;
            return 1;
        }
        if (next != IPPROTO_GRE || inner) break;
        if (fragmented || remaining < 4 || !HAS(p,4)) return 0;
        __u32 flags=read16(p);
        if (flags & 0x4007) return 0;
        type=read16(p+2);
        hlen=4 + ((flags & 0x8000)>>13) + ((flags & 0x2000)>>11) + ((flags & 0x1000)>>10);
        if (hlen > remaining || !HAS(p,hlen)) return 0;
        p += hlen; remaining -= hlen;
        inner=1;
        /* Clear outer IP metadata, preserving only the outer VLAN. */
        __builtin_memset(out->src_addr,0,16);
        __builtin_memset(out->dst_addr,0,16);
        out->valid=0; out->address_family=0; out->pkt_len=0;
        if (type == ETH_P_TEB) {
            if (remaining < 14 || !HAS(p,14)) return 0;
            type=read16(p+12); p+=14; remaining-=14;
#pragma clang loop unroll(disable)
            for (int i=0;i<MAX_VLAN_TAGS;i++) {
                if (!is_vlan(type)) break;
                if (remaining<4 || !HAS(p,4)) return 0;
                type=read16(p+2); p+=4; remaining-=4;
            }
            if (is_vlan(type)) return 0;
        }
    }
    out->event_type=PACKET_EVENT_TYPE_IP;
    out->protocol_kind=PACKET_PROTOCOL_KIND_IPPROTO;
    out->protocol=next;
    out->fragmented=fragmented;
    if (fragmented || !(out->valid & PACKET_VALID_ADDR)) return 1;
    if (next == IPPROTO_TCP) {
        if (remaining<20 || !HAS(p,20)) return 1;
        hlen=(p[12]>>4)*4;
        if (hlen<20 || hlen>remaining || !HAS(p,hlen)) return 1;
        out->tcp_src_port=read16(p); out->tcp_dst_port=read16(p+2);
        out->valid |= PACKET_VALID_TCP;
    } else if (next == IPPROTO_UDP) {
        if (remaining<8 || !HAS(p,8)) return 1;
        len=read16(p+4);
        if (len<8 || len>remaining) return 1;
        out->udp_src_port=read16(p); out->udp_dst_port=read16(p+2);
        out->valid |= PACKET_VALID_UDP;
    }
    return 1;
}
#undef HAS
#undef INLINE
#endif
