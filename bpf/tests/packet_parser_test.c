#include <arpa/inet.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include "xdp_collector.h"
#include "packet_parser.h"

#define CAP 512
static int failures;
#define CHECK(c, msg) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", msg); failures++; } } while (0)

_Static_assert(sizeof(struct packet_event) == 64, "packet_event ABI v3 must be 64 bytes");
_Static_assert(offsetof(struct packet_event, src_addr) == 8, "src address offset");
_Static_assert(offsetof(struct packet_event, dst_addr) == 24, "dst address offset");
_Static_assert(offsetof(struct packet_event, tcp_src_port) == 40, "TCP port offset");
_Static_assert(offsetof(struct packet_event, udp_src_port) == 44, "UDP port offset");
_Static_assert(offsetof(struct packet_event, protocol) == 48, "protocol offset");
_Static_assert(offsetof(struct packet_event, ifindex) == 52, "ifindex offset");
_Static_assert(offsetof(struct packet_event, vlan_id) == 56, "VLAN offset");
_Static_assert(offsetof(struct packet_event, valid) == 62, "validity offset");

struct frame { unsigned char data[CAP]; size_t len; };

static void be16(unsigned char *p, unsigned short v) { v = htons(v); memcpy(p, &v, 2); }
static int parse(struct frame *f, struct parsed_packet *p) { return parse_packet(f->data, f->data + f->len, p); }

static size_t add_vlan_eth(struct frame *f, unsigned short vlan, unsigned short ether_type)
{
    struct ethhdr *eth = (struct ethhdr *)f->data;
    eth->h_proto = htons(ETH_P_8021Q);
    be16(f->data + sizeof(*eth), vlan & 0x0fff);
    be16(f->data + sizeof(*eth) + 2, ether_type);
    return sizeof(*eth) + sizeof(struct vlan_hdr);
}

static size_t add_ipv4(unsigned char *p, unsigned char proto, unsigned short l4_len)
{
    struct iphdr *ip = (struct iphdr *)p;
    memset(ip, 0, sizeof(*ip) + l4_len);
    ip->version = 4; ip->ihl = 5; ip->ttl = 64; ip->protocol = proto;
    ip->tot_len = htons(20 + l4_len);
    ip->saddr = inet_addr("192.0.2.10");
    ip->daddr = inet_addr("198.51.100.20");
    return 20 + l4_len;
}

static size_t add_ipv6(unsigned char *p, unsigned char next, unsigned short l4_len)
{
    struct ipv6hdr *ip6 = (struct ipv6hdr *)p;
    memset(ip6, 0, sizeof(*ip6) + l4_len);
    ip6->version = 6; ip6->nexthdr = next; ip6->hop_limit = 64;
    ip6->payload_len = htons(l4_len);
    inet_pton(AF_INET6, "2001:db8::10", &ip6->saddr);
    inet_pton(AF_INET6, "2001:db8::20", &ip6->daddr);
    return sizeof(*ip6) + l4_len;
}

static void add_tcp(unsigned char *p, unsigned short src, unsigned short dst)
{
    struct tcphdr *tcp = (struct tcphdr *)p;
    memset(tcp, 0, sizeof(*tcp)); tcp->doff = 5;
    tcp->source = htons(src); tcp->dest = htons(dst);
}
static void add_udp(unsigned char *p, unsigned short src, unsigned short dst)
{
    struct udphdr *udp = (struct udphdr *)p;
    memset(udp, 0, sizeof(*udp)); udp->len = htons(sizeof(*udp));
    udp->source = htons(src); udp->dest = htons(dst);
}

static void test_ipv4_tcp(void)
{
    struct frame f = {0}; size_t off = sizeof(struct ethhdr);
    ((struct ethhdr *)f.data)->h_proto = htons(ETH_P_IP);
    off += add_ipv4(f.data + off, IPPROTO_TCP, sizeof(struct tcphdr));
    add_tcp(f.data + sizeof(struct ethhdr) + 20, 54321, 443); f.len = off;
    struct parsed_packet p = {0};
    CHECK(parse(&f, &p), "IPv4 TCP parses");
    CHECK(p.protocol == IPPROTO_TCP && p.address_family == 4, "IPv4 protocol/family");
    CHECK(!memcmp(p.src_addr, &(struct in_addr){.s_addr=inet_addr("192.0.2.10")}, 4), "IPv4 source");
    CHECK(p.tcp_src_port == 54321 && p.tcp_dst_port == 443, "TCP ports separate");
    CHECK(p.valid == (PACKET_VALID_ADDR | PACKET_VALID_PROTO | PACKET_VALID_TCP), "TCP validity");
}

static void test_ipv4_udp_vlan(void)
{
    struct frame f = {0}; size_t off = add_vlan_eth(&f, 123, ETH_P_IP);
    off += add_ipv4(f.data + off, IPPROTO_UDP, sizeof(struct udphdr));
    add_udp(f.data + sizeof(struct ethhdr) + sizeof(struct vlan_hdr) + 20, 5353, 53); f.len = off;
    struct parsed_packet p = {0};
    CHECK(parse(&f, &p), "VLAN IPv4 UDP parses");
    CHECK(p.vlan_id == 123 && p.vlan_tag_count == 1, "outer VLAN captured");
    CHECK(p.udp_src_port == 5353 && p.udp_dst_port == 53, "UDP ports separate");
}

static void test_arp_vlan_only(void)
{
    struct frame f = {0}; size_t off = add_vlan_eth(&f, 77, ETH_P_ARP);
    memset(f.data + off, 0, 28); f.len = off + 28;
    be16(f.data + off, 1); be16(f.data + off + 2, ETH_P_IP);
    f.data[off + 4] = 6; f.data[off + 5] = 4; be16(f.data + off + 6, 1);
    struct parsed_packet p = {0};
    CHECK(parse(&f, &p), "ARP parses");
    CHECK(p.event_type == PACKET_EVENT_TYPE_ARP && p.vlan_id == 77, "ARP event and VLAN");
    CHECK(p.valid == 0, "ARP validity");
    CHECK(p.protocol == 0 && p.address_family == 0 && p.tcp_src_port == 0 && p.udp_dst_port == 0, "ARP has no IP/port metadata");
}

static void test_ipv6_vlan_protocol_only(void)
{
    struct frame f = {0}; size_t off = add_vlan_eth(&f, 409, ETH_P_IPV6);
    off += add_ipv6(f.data + off, IPPROTO_UDP, sizeof(struct udphdr));
    add_udp(f.data + sizeof(struct ethhdr) + sizeof(struct vlan_hdr) + sizeof(struct ipv6hdr), 1000, 2000); f.len = off;
    struct parsed_packet p = {0};
    CHECK(parse(&f, &p), "IPv6 parses");
    CHECK(p.vlan_id == 409 && p.protocol == IPPROTO_UDP, "IPv6 VLAN and next-header protocol");
    CHECK(p.address_family == 6 && p.src_addr[0] == 0 && p.udp_src_port == 0, "standalone IPv6 exports protocol only");
    CHECK(p.valid == PACKET_VALID_PROTO, "direct IPv6 validity");
}

static void test_ipv6_extension_header(void)
{
    struct frame f = {0}; size_t off = sizeof(struct ethhdr);
    ((struct ethhdr *)f.data)->h_proto = htons(ETH_P_IPV6);
    off += add_ipv6(f.data + off, IPPROTO_HOPOPTS, 8 + sizeof(struct udphdr));
    unsigned char *ext = f.data + sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
    ext[0] = IPPROTO_UDP; ext[1] = 0;
    add_udp(ext + 8, 1234, 4321); f.len = off;
    struct parsed_packet p = {0};
    CHECK(parse(&f, &p), "IPv6 extension header parses");
    CHECK(p.protocol == IPPROTO_UDP, "IPv6 terminal next header extracted");
}

static void test_gre_ipv4_tcp_outer_vlan(void)
{
    struct frame f = {0}; size_t off = add_vlan_eth(&f, 222, ETH_P_IP);
    size_t outer_ip_off = off;
    off += add_ipv4(f.data + off, IPPROTO_GRE, 4 + 20 + sizeof(struct tcphdr));
    struct gre_base_hdr *gre = (struct gre_base_hdr *)(f.data + outer_ip_off + 20);
    gre->flags = 0; gre->protocol = htons(ETH_P_IP);
    size_t inner_off = outer_ip_off + 20 + sizeof(*gre);
    off = inner_off + add_ipv4(f.data + inner_off, IPPROTO_TCP, sizeof(struct tcphdr));
    add_tcp(f.data + inner_off + 20, 3456, 443); f.len = off;
    struct parsed_packet p = {0};
    CHECK(parse(&f, &p), "GRE IPv4/TCP parses");
    CHECK(p.vlan_id == 222, "GRE uses outer VLAN");
    CHECK(p.protocol == IPPROTO_TCP && p.tcp_src_port == 3456 && p.tcp_dst_port == 443, "GRE uses inner TCP metadata");
    CHECK(!memcmp(p.src_addr, &(struct in_addr){.s_addr=inet_addr("192.0.2.10")}, 4), "GRE inner source IP");
}

static void test_gre_ipv6_udp_teb(void)
{
    struct frame f = {0}; size_t off = add_vlan_eth(&f, 333, ETH_P_IP);
    size_t outer_ip_off = off;
    off += add_ipv4(f.data + off, IPPROTO_GRE, 4 + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr));
    struct gre_base_hdr *gre = (struct gre_base_hdr *)(f.data + outer_ip_off + 20);
    gre->flags = 0; gre->protocol = htons(ETH_P_TEB);
    size_t inner_eth_off = outer_ip_off + 20 + sizeof(*gre);
    struct ethhdr *inner_eth = (struct ethhdr *)(f.data + inner_eth_off);
    inner_eth->h_proto = htons(ETH_P_IPV6);
    size_t inner_ip_off = inner_eth_off + sizeof(*inner_eth);
    off = inner_ip_off + add_ipv6(f.data + inner_ip_off, IPPROTO_UDP, sizeof(struct udphdr));
    add_udp(f.data + inner_ip_off + sizeof(struct ipv6hdr), 1111, 2222); f.len = off;
    struct parsed_packet p = {0};
    CHECK(parse(&f, &p), "GRE transparent-Ethernet IPv6/UDP parses");
    CHECK(p.vlan_id == 333 && p.address_family == 6, "GRE inner IPv6 with outer VLAN");
    CHECK(p.protocol == IPPROTO_UDP && p.udp_src_port == 1111 && p.udp_dst_port == 2222, "GRE inner IPv6 UDP metadata");
    CHECK(p.src_addr[0] == 0x20 && p.dst_addr[0] == 0x20, "GRE inner IPv6 addresses extracted");
}

static void test_gre_key_optional_header(void)
{
    struct frame f = {0}; size_t off = sizeof(struct ethhdr);
    ((struct ethhdr *)f.data)->h_proto = htons(ETH_P_IP);
    off += add_ipv4(f.data + off, IPPROTO_GRE, 8 + 20);
    struct gre_base_hdr *gre = (struct gre_base_hdr *)(f.data + sizeof(struct ethhdr) + 20);
    gre->flags = htons(0x2000); gre->protocol = htons(ETH_P_IP);
    be16((unsigned char *)gre + 4, 0x1234); be16((unsigned char *)gre + 6, 0x5678);
    size_t inner_off = sizeof(struct ethhdr) + 20 + 8;
    off = inner_off + add_ipv4(f.data + inner_off, IPPROTO_ICMP, 0); f.len = off;
    struct parsed_packet p = {0};
    CHECK(parse(&f, &p), "GRE with key optional field parses");
    CHECK(p.protocol == IPPROTO_ICMP, "GRE key offset handled");
}

static void test_gre_unknown_ethertype(void)
{
    struct frame f = {0}; size_t off = sizeof(struct ethhdr);
    ((struct ethhdr *)f.data)->h_proto = htons(ETH_P_IP);
    off += add_ipv4(f.data + off, IPPROTO_GRE, 4);
    struct gre_base_hdr *gre = (struct gre_base_hdr *)(f.data + sizeof(struct ethhdr) + 20);
    gre->flags = 0; gre->protocol = htons(0x88B5); f.len = off;
    struct parsed_packet p = {0};
    CHECK(parse(&f, &p), "unknown GRE payload remains observable");
    CHECK(p.event_type == PACKET_EVENT_TYPE_OTHER && p.protocol == 0x88B5 && p.protocol_kind == PACKET_PROTOCOL_KIND_ETHERTYPE, "unknown GRE protocol type retained");
}

static void test_truncated_vlan_rejected(void)
{
    struct frame f = {0}; ((struct ethhdr *)f.data)->h_proto = htons(ETH_P_8021Q);
    f.len = sizeof(struct ethhdr) + 2;
    struct parsed_packet p = {0};
    CHECK(!parse(&f, &p), "truncated VLAN header rejected");
}

static void test_non_gre_unsupported_ethertype_ignored(void)
{
    struct frame f = {0}; ((struct ethhdr *)f.data)->h_proto = htons(0x88B5);
    f.len = sizeof(struct ethhdr);
    struct parsed_packet p = {0};
    CHECK(!parse(&f, &p), "unsupported non-GRE EtherType ignored");
}

int main(void)
{
    test_ipv4_tcp();
    test_ipv4_udp_vlan();
    test_arp_vlan_only();
    test_ipv6_vlan_protocol_only();
    test_ipv6_extension_header();
    test_gre_ipv4_tcp_outer_vlan();
    test_gre_ipv6_udp_teb();
    test_gre_key_optional_header();
    test_gre_unknown_ethertype();
    test_truncated_vlan_rejected();
    test_non_gre_unsupported_ethertype_ignored();

    if (failures) {
        fprintf(stderr, "FAILED: %d C packet-parser checks\n", failures);
        return EXIT_FAILURE;
    }
    printf("PASS: C packet-parser checks; packet_event ABI v%d is %zu bytes.\n",
           PACKET_EVENT_ABI_VERSION, sizeof(struct packet_event));
    return EXIT_SUCCESS;
}
