#ifndef __PACKET_PARSER_H
#define __PACKET_PARSER_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/in.h>

#define ETH_P_8021Q  0x8100
#define ETH_P_8021AD 0x88A8
#define ETH_P_IPV6   0x86DD
#define ETH_P_ARP    0x0806
#define ETH_P_TEB    0x6558
#ifndef IPPROTO_GRE
#define IPPROTO_GRE  47
#endif
#define MAX_VLAN_TAGS 2
#define MAX_IPV6_EXT_HEADERS 6

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define packet_be16_to_cpu(v) __builtin_bswap16(v)
#else
#define packet_be16_to_cpu(v) (v)
#endif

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
    __u8 fragmented; /* parser-only state; not part of packet_event ABI */
};

struct l2_info {
    void *payload;
    __u16 ether_type;
    __u16 vlan_id;
    __u8 vlan_tag_count;
};

static __inline__ __attribute__((always_inline))
int parse_l2(void *data, void *data_end, struct l2_info *out)
{
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return 0;

    __u16 proto = packet_be16_to_cpu(eth->h_proto);
    void *cursor = (void *)(eth + 1);
    __u16 vlan_id = 0;
    __u8 vlan_count = 0;

#pragma unroll
    for (int i = 0; i < MAX_VLAN_TAGS; i++) {
        if (proto != ETH_P_8021Q && proto != ETH_P_8021AD)
            break;

        struct vlan_hdr *vh = cursor;
        if ((void *)(vh + 1) > data_end)
            return 0;

        vlan_id = packet_be16_to_cpu(vh->tci) & 0x0fff;
        vlan_count++;
        proto = packet_be16_to_cpu(vh->encapsulated_proto);
        cursor = (void *)(vh + 1);
    }

    out->payload = cursor;
    out->ether_type = proto;
    out->vlan_id = vlan_id;
    out->vlan_tag_count = vlan_count;
    return 1;
}

static __inline__ __attribute__((always_inline))
int parse_ports(void *l4, void *limit, __u8 protocol,
                struct parsed_packet *out, int fragmented)
{
    if (fragmented)
        return 1;

    if (protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > limit)
            return 1;
        if (tcp->doff < 5 || tcp->doff > 15)
            return 1;
        if ((void *)tcp + ((__u32)tcp->doff * 4) > limit)
            return 1;
        out->tcp_src_port = packet_be16_to_cpu(tcp->source);
        out->tcp_dst_port = packet_be16_to_cpu(tcp->dest);
    } else if (protocol == IPPROTO_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > limit)
            return 1;
        out->udp_src_port = packet_be16_to_cpu(udp->source);
        out->udp_dst_port = packet_be16_to_cpu(udp->dest);
    }
    return 1;
}

static __inline__ __attribute__((always_inline))
int parse_ipv4(void *data, void *data_end, struct parsed_packet *out,
               int extract_addresses)
{
    struct iphdr *ip = data;
    if ((void *)(ip + 1) > data_end || ip->version != 4 ||
        ip->ihl < 5 || ip->ihl > 15)
        return 0;

    __u32 ihl_len = (__u32)ip->ihl * 4;
    void *l4 = (void *)ip + ihl_len;
    if (l4 > data_end)
        return 0;

    __u16 total_len = packet_be16_to_cpu(ip->tot_len);
    if (total_len < ihl_len || (void *)ip + total_len > data_end)
        return 0;

    __u16 frag = packet_be16_to_cpu(ip->frag_off);
    int fragmented = (frag & 0x3fff) != 0;
    out->fragmented = fragmented;

    out->protocol = ip->protocol;
    out->protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO;
    out->address_family = 4;
    out->event_type = PACKET_EVENT_TYPE_IP;
    out->pkt_len = total_len;

    if (extract_addresses) {
        __builtin_memcpy(out->src_addr, &ip->saddr, 4);
        __builtin_memcpy(out->dst_addr, &ip->daddr, 4);
    }

    return parse_ports(l4, (void *)ip + total_len, ip->protocol,
                       out, fragmented);
}

static __inline__ __attribute__((always_inline))
int parse_ipv6(void *data, void *data_end, struct parsed_packet *out,
               int extract_addresses)
{
    struct ipv6hdr *ip6 = data;
    if ((void *)(ip6 + 1) > data_end || ip6->version != 6)
        return 0;

    __u16 payload_len = packet_be16_to_cpu(ip6->payload_len);
    void *ip6_end = (void *)(ip6 + 1) + payload_len;
    if (ip6_end > data_end)
        return 0;

    __u8 next = ip6->nexthdr;
    void *cursor = (void *)(ip6 + 1);
    int fragmented = 0;

    /* Bounded extension-header walk for verifier-friendly parsing. */
#pragma unroll
    for (int i = 0; i < MAX_IPV6_EXT_HEADERS; i++) {
        if (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING ||
            next == IPPROTO_DSTOPTS || next == IPPROTO_MH) {
            struct ipv6_opt_hdr *ext = cursor;
            if ((void *)(ext + 1) > ip6_end)
                return 0;
            __u32 ext_len = ((__u32)ext->hdrlen + 1) * 8;
            if (cursor + ext_len > ip6_end)
                return 0;
            next = ext->nexthdr;
            cursor += ext_len;
        } else if (next == IPPROTO_FRAGMENT) {
            struct packet_ipv6_frag_hdr *frag = cursor;
            if ((void *)(frag + 1) > ip6_end)
                return 0;
            __u16 frag_off = packet_be16_to_cpu(frag->frag_off);
            fragmented = (frag_off & 0xfff8) != 0;
            out->fragmented = fragmented;
            next = frag->nexthdr;
            cursor = (void *)(frag + 1);
        } else if (next == IPPROTO_AH) {
            struct ip_auth_hdr *ah = cursor;
            if ((void *)(ah + 1) > ip6_end)
                return 0;
            __u32 ah_len = ((__u32)ah->hdrlen + 2) * 4;
            if (cursor + ah_len > ip6_end)
                return 0;
            next = ah->nexthdr;
            cursor += ah_len;
        } else {
            break;
        }
    }

    if (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING ||
        next == IPPROTO_DSTOPTS || next == IPPROTO_FRAGMENT ||
        next == IPPROTO_AH || next == IPPROTO_MH)
        return 0;

    out->protocol = next;
    out->protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO;
    out->address_family = 6;
    out->event_type = PACKET_EVENT_TYPE_IP;
    out->pkt_len = payload_len + sizeof(*ip6);

    if (extract_addresses) {
        __builtin_memcpy(out->src_addr, &ip6->saddr, 16);
        __builtin_memcpy(out->dst_addr, &ip6->daddr, 16);
    }

    return parse_ports(cursor, ip6_end, next, out, fragmented);
}

static __inline__ __attribute__((always_inline))
int parse_arp(void *data, void *data_end, struct parsed_packet *out)
{
    /* Validate the fixed Ethernet/IPv4 ARP header before reporting it. */
    struct arp_eth_ipv4 {
        __be16 htype;
        __be16 ptype;
        __u8 hlen;
        __u8 plen;
        __be16 oper;
        __u8 sha[6];
        __u8 spa[4];
        __u8 tha[6];
        __u8 tpa[4];
    };
    struct arp_eth_ipv4 *arp = data;
    if ((void *)(arp + 1) > data_end)
        return 0;
    if (packet_be16_to_cpu(arp->htype) != 1 ||
        packet_be16_to_cpu(arp->ptype) != ETH_P_IP ||
        arp->hlen != 6 || arp->plen != 4)
        return 0;

    out->event_type = PACKET_EVENT_TYPE_ARP;
    out->protocol = 0;
    out->protocol_kind = 0;
    out->address_family = 0;
    out->pkt_len = sizeof(*arp);
    return 1;
}

static __inline__ __attribute__((always_inline))
int parse_network_payload(__u16 ether_type, void *payload, void *data_end,
                          struct parsed_packet *out, int extract_addresses)
{
    if (ether_type == ETH_P_IP)
        return parse_ipv4(payload, data_end, out, extract_addresses);
    if (ether_type == ETH_P_IPV6)
        return parse_ipv6(payload, data_end, out, extract_addresses);
    if (ether_type == ETH_P_ARP)
        return parse_arp(payload, data_end, out);

    /* Preserve visibility of other GRE payload types as numeric EtherTypes. */
    out->event_type = PACKET_EVENT_TYPE_OTHER;
    out->protocol = ether_type;
    out->protocol_kind = PACKET_PROTOCOL_KIND_ETHERTYPE;
    out->address_family = 0;
    return 1;
}

static __inline__ __attribute__((always_inline))
int parse_gre(void *data, void *data_end, struct parsed_packet *out)
{
    struct gre_base_hdr *gre = data;
    if ((void *)(gre + 1) > data_end)
        return 0;

    __u16 flags = packet_be16_to_cpu(gre->flags);
    __u16 gre_proto = packet_be16_to_cpu(gre->protocol);
    __u16 version = flags & 0x0007;

    /* Reject unsupported GRE versions and source-routing. */
    if (version != 0 || (flags & 0x4000))
        return 0;

    void *cursor = (void *)(gre + 1);
    if (flags & 0x8000) { /* checksum + reserved1 */
        if (cursor + 4 > data_end)
            return 0;
        cursor += 4;
    }
    if (flags & 0x2000) { /* key */
        if (cursor + 4 > data_end)
            return 0;
        cursor += 4;
    }
    if (flags & 0x1000) { /* sequence */
        if (cursor + 4 > data_end)
            return 0;
        cursor += 4;
    }

    if (gre_proto == ETH_P_TEB) {
        struct l2_info inner_l2 = {};
        if (!parse_l2(cursor, data_end, &inner_l2))
            return 0;
        /* Keep the outer packet's VLAN metadata; inner VLANs are not exported. */
        return parse_network_payload(inner_l2.ether_type,
                                     inner_l2.payload, data_end,
                                     out, 1);
    }

    return parse_network_payload(gre_proto, cursor, data_end, out, 1);
}

/* Parse one outer Ethernet frame. GRE exports inner metadata and outer VLAN. */
static __inline__ __attribute__((always_inline))
int parse_packet(void *data, void *data_end, struct parsed_packet *out)
{
    struct l2_info l2 = {};
    if (!parse_l2(data, data_end, &l2))
        return 0;

    out->vlan_id = l2.vlan_id;
    out->vlan_tag_count = l2.vlan_tag_count;

    if (l2.ether_type == ETH_P_IP) {
        struct iphdr *outer = l2.payload;
        if ((void *)(outer + 1) > data_end || outer->version != 4 ||
            outer->ihl < 5 || outer->ihl > 15)
            return 0;
        if (outer->protocol == IPPROTO_GRE) {
            if (packet_be16_to_cpu(outer->frag_off) & 0x3fff)
                return 0;
            void *gre = (void *)outer + ((__u32)outer->ihl * 4);
            __u16 outer_len = packet_be16_to_cpu(outer->tot_len);
            if (outer_len < ((__u32)outer->ihl * 4) ||
                (void *)outer + outer_len > data_end)
                return 0;
            return parse_gre(gre, (void *)outer + outer_len, out);
        }
        return parse_ipv4(l2.payload, data_end, out, 1);
    }

    if (l2.ether_type == ETH_P_IPV6) {
        struct ipv6hdr *outer6 = l2.payload;
        if ((void *)(outer6 + 1) > data_end || outer6->version != 6)
            return 0;
        /* Walk the outer IPv6 extension chain to detect IPv6-carried GRE. */
        struct parsed_packet outer_meta = {};
        if (!parse_ipv6(l2.payload, data_end, &outer_meta, 0))
            return 0;
        if (outer_meta.protocol == IPPROTO_GRE) {
            if (outer_meta.fragmented)
                return 0;
            /* Re-walk to locate the GRE header after IPv6 extensions. */
            __u8 next = outer6->nexthdr;
            void *cursor = (void *)(outer6 + 1);
#pragma unroll
            for (int i = 0; i < MAX_IPV6_EXT_HEADERS; i++) {
                if (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING ||
                    next == IPPROTO_DSTOPTS || next == IPPROTO_MH) {
                    struct ipv6_opt_hdr *ext = cursor;
                    if ((void *)(ext + 1) > data_end) return 0;
                    __u32 n = ((__u32)ext->hdrlen + 1) * 8;
                    if (cursor + n > data_end) return 0;
                    next = ext->nexthdr; cursor += n;
                } else if (next == IPPROTO_FRAGMENT) {
                    struct packet_ipv6_frag_hdr *frag = cursor;
                    if ((void *)(frag + 1) > data_end) return 0;
                    next = frag->nexthdr; cursor = (void *)(frag + 1);
                } else if (next == IPPROTO_AH) {
                    struct ip_auth_hdr *ah = cursor;
                    if ((void *)(ah + 1) > data_end) return 0;
                    __u32 n = ((__u32)ah->hdrlen + 2) * 4;
                    if (cursor + n > data_end) return 0;
                    next = ah->nexthdr; cursor += n;
                } else {
                    break;
                }
            }
            __u16 plen = packet_be16_to_cpu(outer6->payload_len);
            return parse_gre(cursor, (void *)(outer6 + 1) + plen, out);
        }

        /* Direct IPv6 requirement: VLAN + terminal protocol only. */
        out->protocol = outer_meta.protocol;
        out->protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO;
        out->event_type = PACKET_EVENT_TYPE_IP;
        out->address_family = 6;
        out->pkt_len = outer_meta.pkt_len;
        return 1;
    }

    if (l2.ether_type == ETH_P_ARP)
        return parse_arp(l2.payload, data_end, out);

    /* Non-IP Ethernet frames are not currently emitted except GRE payloads. */
    return 0;
}

#endif
