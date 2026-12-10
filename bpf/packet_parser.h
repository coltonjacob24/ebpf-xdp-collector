#ifndef __PACKET_PARSER_H
#define __PACKET_PARSER_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/in.h>

#define ETH_P_8021Q  0x8100
#define ETH_P_8021AD 0x88A8
#define IP_V6 0x86DD
#define ARP 0x0806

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
    __be16 protocol;  // EtherType of encapsulated packet
};

struct parsed_packet {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8 protocol;
    __u16 pkt_len;
    __u16 vlan_id;
    __u8 vlan_tag_count;
};

static __inline__ __attribute__((always_inline))
int parse_ipv4_packet(void *data, void *data_end,
                      struct parsed_packet *out)
{
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return 0;

    __u16 proto = packet_be16_to_cpu(eth->h_proto);
    void *network_header = (void *)(eth + 1);
    __u16 vlan_id = 0;
    __u8 vlan_tag_count = 0;

    /*
     * Support ordinary 802.1Q and 802.1ad VLAN tags.
     * Allow up to two tags for QinQ.
     */
    #pragma unroll
    for (int i = 0; i < 2; i++) {
        if (proto != ETH_P_8021Q && proto != ETH_P_8021AD)
            break;

        struct vlan_hdr *vlan = network_header;

        if ((void *)(vlan + 1) > data_end)
            return 0;

        __u16 tci = packet_be16_to_cpu(vlan->tci);

        vlan_id = tci & 0x0fff;
        vlan_tag_count++;

        proto = packet_be16_to_cpu(vlan->encapsulated_proto);
        network_header = (void *)(vlan + 1);
    }

    if (proto != ETH_P_IP)
        return 0;

    struct iphdr *ip = network_header;

    if ((void *)(ip + 1) > data_end)
        return 0;

    if (ip->version != 4)
        return 0;

    if (ip->ihl < 5 || ip->ihl > 15)
        return 0;

    __u32 ihl_bytes = (__u32)ip->ihl * 4;
    void *l4 = (void *)ip + ihl_bytes;

    if (l4 > data_end)
        return 0;

    const volatile __u8 *ip_len_bytes =
        (const volatile __u8 *)&ip->tot_len;

    __u32 ip_len =
        ((__u32)ip_len_bytes[0] << 8) |
        (__u32)ip_len_bytes[1];

    if (ip_len < ihl_bytes)
        return 0;

    void *ip_end = (void *)ip + ip_len;

    __u16 src_port = 0;
    __u16 dst_port = 0;

    __u16 frag = packet_be16_to_cpu(ip->frag_off);

    if ((frag & 0x3fff) == 0) {

        if (ip->protocol == IPPROTO_TCP) {

            struct tcphdr *tcp = l4;

            if ((void *)tcp + sizeof(struct tcphdr) > data_end)
                goto transport_done;

            if ((void *)tcp + sizeof(struct tcphdr) > ip_end)
                goto transport_done;

            __u8 doff = tcp->doff;

            if (doff < 5 || doff > 15)
                goto transport_done;

            __u32 tcp_len = (__u32)doff * 4;

            if ((void *)tcp + tcp_len > data_end)
                goto transport_done;

            if ((void *)tcp + tcp_len > ip_end)
                goto transport_done;

            src_port = packet_be16_to_cpu(tcp->source);
            dst_port = packet_be16_to_cpu(tcp->dest);

        } else if (ip->protocol == IPPROTO_UDP) {

            struct udphdr *udp = l4;

            if ((void *)udp + sizeof(struct udphdr) > data_end)
                goto transport_done;

            if ((void *)udp + sizeof(struct udphdr) > ip_end)
                goto transport_done;

            src_port = packet_be16_to_cpu(udp->source);
            dst_port = packet_be16_to_cpu(udp->dest);
        }
    }

transport_done:
    if (ip_end > data_end)
        return 0;

    out->src_ip = ip->saddr;
    out->dst_ip = ip->daddr;
    out->src_port = src_port;
    out->dst_port = dst_port;
    out->protocol = ip->protocol;
    out->pkt_len = (__u16)ip_len;
    out->vlan_id = vlan_id;
    out->vlan_tag_count = vlan_tag_count;

    return 1;
}

#endif
