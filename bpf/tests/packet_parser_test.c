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
#include "packet_fixtures.h"

static int failures;
#define CHECK(c, msg) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", msg); failures++; } } while (0)

_Static_assert(
    PACKET_EVENT_ABI_VERSION == 3,
    "Unexpected ABI version");

_Static_assert(
    sizeof(struct packet_event) == 64,
    "Event must be 64 bytes");

#define ASSERT_OFFSET(field, offset) \
    _Static_assert( \
        offsetof(struct packet_event, field) == offset, \
        "Invalid ABI offset: " #field)

ASSERT_OFFSET(timestamp_ns,   0);
ASSERT_OFFSET(src_addr,       8);
ASSERT_OFFSET(dst_addr,      24);
ASSERT_OFFSET(tcp_src_port,  40);
ASSERT_OFFSET(tcp_dst_port,  42);
ASSERT_OFFSET(udp_src_port,  44);
ASSERT_OFFSET(udp_dst_port,  46);
ASSERT_OFFSET(protocol,      48);
ASSERT_OFFSET(pkt_len,       50);
ASSERT_OFFSET(ifindex,       52);
ASSERT_OFFSET(vlan_id,       56);
ASSERT_OFFSET(vlan_tag_count,58);
ASSERT_OFFSET(address_family,59);
ASSERT_OFFSET(event_type,    60);
ASSERT_OFFSET(protocol_kind, 61);
ASSERT_OFFSET(valid,         62);
ASSERT_OFFSET(reserved,      63);

#undef ASSERT_OFFSET

static int parse(struct frame *f, struct parsed_packet *p) { return parse_packet(f->data, f->data + f->len, p); }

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

static void test_vlan_zero(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(&f, 0, ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN);

    add_udp(
        f.data + off + FIX_IPV4_LEN,
        1234,
        53);

    CHECK(parse(&f, &p),
          "VLAN zero parses");

    CHECK(p.vlan_id == 0,
          "VLAN zero retained");

    CHECK(p.vlan_tag_count == 1,
          "VLAN zero is not untagged");
}

static void test_qinq(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_qinq_eth(
        &f,
        100,
        200,
        ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN);

    add_tcp(
        f.data + off + FIX_IPV4_LEN,
        1234,
        443);

    CHECK(parse(&f, &p),
          "QinQ parses");

    CHECK(p.vlan_tag_count == 2,
          "Two VLAN headers detected");

    CHECK(p.vlan_id == 200,
          "Innermost outer VLAN retained");
}

static void test_tcp_zero_port(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data,
        ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN);

    add_tcp(
        f.data + off + FIX_IPV4_LEN,
        0,
        443);

    CHECK(parse(&f, &p),
          "TCP zero port parses");

    CHECK(p.tcp_src_port == 0,
          "TCP zero port retained");

    CHECK(p.valid & PACKET_VALID_TCP,
          "TCP zero port marked present");
}

static void test_udp_zero_port(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data,
        ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN);

    add_udp(
        f.data + off + FIX_IPV4_LEN,
        1234,
        0);

    CHECK(parse(&f, &p),
          "UDP zero port parses");

    CHECK(p.udp_dst_port == 0,
          "UDP zero port retained");

    CHECK(p.valid & PACKET_VALID_UDP,
          "UDP zero port marked present");
}

static void test_gre_distinct_addresses(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f,
        555,
        ETH_P_IP);

    f.len = off + add_ipv4_addr(
        f.data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN +
        FIX_IPV4_LEN +
        FIX_TCP_LEN,
        "10.0.0.1",
        "10.0.0.2");

    off += FIX_IPV4_LEN;

    off += add_gre(
        f.data + off,
        0,
        ETH_P_IP);

    add_ipv4_addr(
        f.data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN,
        "192.0.2.100",
        "198.51.100.200");

    off += FIX_IPV4_LEN;

    add_tcp(
        f.data + off,
        54321,
        443);

    CHECK(parse(&f, &p),
          "GRE distinct addresses parses");

    CHECK(address_equals(
              p.src_addr,
              AF_INET,
              "192.0.2.100"),
          "GRE uses inner source address");

    CHECK(address_equals(
              p.dst_addr,
              AF_INET,
              "198.51.100.200"),
          "GRE uses inner destination address");

    CHECK(p.protocol == IPPROTO_TCP,
          "GRE uses inner protocol");

    CHECK(p.tcp_src_port == 54321 &&
          p.tcp_dst_port == 443,
          "GRE uses inner TCP ports");

    CHECK(p.vlan_id == 555 &&
          p.vlan_tag_count == 1,
          "GRE preserves outer VLAN");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO |
           PACKET_VALID_TCP),
          "GRE metadata validity");
}

static void test_ipv6_six_extensions(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f,
        600,
        ETH_P_IPV6);

    f.len = off + add_ipv6(
        f.data + off,
        IPPROTO_HOPOPTS,
        6 * 8 + FIX_UDP_LEN);

    off += FIX_IPV6_LEN;

    for (int i = 0; i < 6; i++) {
        off += add_ipv6_ext(
            f.data + off,
            i == 5
                ? IPPROTO_UDP
                : IPPROTO_DSTOPTS);
    }

    add_udp(f.data + off, 1000, 2000);

    CHECK(parse(&f, &p),
          "Six IPv6 extensions parse");

    CHECK(p.protocol == IPPROTO_UDP,
          "Six extensions resolve terminal UDP");

    CHECK(p.vlan_id == 600,
          "IPv6 extension traversal preserves VLAN");

    CHECK(p.valid == PACKET_VALID_PROTO,
          "Standalone IPv6 protocol-only validity");
}

static void test_ipv6_seven_extensions(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data,
        ETH_P_IPV6);

    f.len = off + add_ipv6(
        f.data + off,
        IPPROTO_HOPOPTS,
        7 * 8 + FIX_UDP_LEN);

    off += FIX_IPV6_LEN;

    for (int i = 0; i < 7; i++) {
        off += add_ipv6_ext(
            f.data + off,
            i == 6
                ? IPPROTO_UDP
                : IPPROTO_DSTOPTS);
    }

    add_udp(f.data + off, 1000, 2000);

    CHECK(!parse(&f, &p),
          "Seven IPv6 extensions rejected");
}


static void test_truncated_ethernet(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    add_eth(f.data, ETH_P_IP);

    f.len = FIX_ETH_LEN - 1;

    CHECK(!parse(&f, &p),
          "Truncated Ethernet header rejected");
}

static void test_excessive_vlan_depth(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data,
        ETH_P_8021AD);

    off += add_vlan(
        f.data + off,
        100,
        ETH_P_8021Q);

    off += add_vlan(
        f.data + off,
        200,
        ETH_P_8021Q);

    off += add_vlan(
        f.data + off,
        300,
        ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN);

    add_udp(
        f.data + off + FIX_IPV4_LEN,
        1234,
        53);

    CHECK(!parse(&f, &p),
          "Three VLAN tags rejected");
}


static void test_truncated_ipv4(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data,
        ETH_P_IP);

    add_ipv4(
        f.data + off,
        IPPROTO_TCP,
        0);

    f.len = off + FIX_IPV4_LEN - 1;

    CHECK(!parse(&f, &p),
          "Truncated IPv4 header rejected");
}

static void test_ipv4_icmp(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f,
        101,
        ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_ICMP,
        8);

    /* ICMP Echo Request. */
    f.data[off + FIX_IPV4_LEN] = 8;

    CHECK(parse(&f, &p),
          "IPv4 ICMP parses");

    CHECK(p.event_type == PACKET_EVENT_TYPE_IP,
          "ICMP IP event type");

    CHECK(p.protocol == IPPROTO_ICMP,
          "ICMP protocol extracted");

    CHECK(p.protocol_kind ==
          PACKET_PROTOCOL_KIND_IPPROTO,
          "ICMP protocol kind");

    CHECK(p.address_family == 4,
          "ICMP IPv4 address family");

    CHECK(address_equals(
              p.src_addr,
              AF_INET,
              "192.0.2.10"),
          "ICMP source address");

    CHECK(address_equals(
              p.dst_addr,
              AF_INET,
              "198.51.100.20"),
          "ICMP destination address");

    CHECK(p.vlan_id == 101 &&
          p.vlan_tag_count == 1,
          "ICMP VLAN metadata");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO),
          "ICMP address and protocol validity");

    CHECK(p.tcp_src_port == 0 &&
          p.tcp_dst_port == 0 &&
          p.udp_src_port == 0 &&
          p.udp_dst_port == 0,
          "ICMP has no transport ports");
}

static void test_ipv4_options(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    const size_t options_len = 4;
    const size_t header_len =
        FIX_IPV4_LEN + options_len;

    size_t off = add_eth(
        f.data,
        ETH_P_IP);

    unsigned char *ip = f.data + off;

    f.len = off + add_ipv4(
        ip,
        IPPROTO_TCP,
        options_len + FIX_TCP_LEN);

    /* IPv4 version 4, IHL 6 (24 bytes). */
    ip[0] = 0x46;

    /* Four NOP option bytes. */
    memset(ip + FIX_IPV4_LEN, 1, options_len);

    add_tcp(
        ip + header_len,
        45678,
        443);

    CHECK(parse(&f, &p),
          "IPv4 options parse");

    CHECK(p.protocol == IPPROTO_TCP,
          "IPv4 options preserve protocol");

    CHECK(p.tcp_src_port == 45678 &&
          p.tcp_dst_port == 443,
          "TCP offset accounts for IPv4 options");

    CHECK(p.pkt_len ==
          header_len + FIX_TCP_LEN,
          "IPv4 options packet length");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO |
           PACKET_VALID_TCP),
          "IPv4 options metadata validity");
}

static void test_ipv4_invalid_ihl(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data,
        ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN);

    /* Invalid IHL: 16-byte IPv4 header. */
    f.data[off] = 0x44;

    CHECK(!parse(&f, &p),
          "IPv4 IHL below minimum rejected");
}

static void test_ipv4_invalid_total_length(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data,
        ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN);

    /*
     * Case A: declared total length is
     * smaller than the IPv4 header.
     */
    be16(f.data + off + 2, 19);

    CHECK(!parse(&f, &p),
          "IPv4 total length below IHL rejected");

    memset(&p, 0, sizeof(p));

    /*
     * Case B: declared total length exceeds
     * the available packet bytes.
     */
    be16(f.data + off + 2, 1500);

    CHECK(!parse(&f, &p),
          "IPv4 total length beyond frame rejected");
}


static void test_ipv4_first_fragment(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f,
        123,
        ETH_P_IP);

    unsigned char *ip = f.data + off;

    f.len = off + add_ipv4(
        ip,
        IPPROTO_TCP,
        FIX_TCP_LEN + 4);

    /* More Fragments flag; offset zero. */
    be16(ip + 6, 0x2000);

    add_tcp(
        ip + FIX_IPV4_LEN,
        12345,
        443);

    CHECK(parse(&f, &p),
          "IPv4 first fragment parses");

    CHECK(p.fragmented == 1,
          "IPv4 first fragment detected");

    CHECK(p.protocol == IPPROTO_TCP,
          "First fragment protocol retained");

    CHECK(p.vlan_id == 123,
          "First fragment VLAN retained");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO),
          "First fragment suppresses TCP validity");

    CHECK(p.tcp_src_port == 0 &&
          p.tcp_dst_port == 0,
          "First fragment suppresses TCP ports");
}

static void test_ipv4_noninitial_fragment(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data,
        ETH_P_IP);

    unsigned char *ip = f.data + off;

    f.len = off + add_ipv4(
        ip,
        IPPROTO_UDP,
        16);

    /* Nonzero fragment offset. */
    be16(ip + 6, 0x0001);

    /*
     * Payload resembles UDP but must not
     * be interpreted as a UDP header.
     */
    add_udp(
        ip + FIX_IPV4_LEN,
        5555,
        53);

    CHECK(parse(&f, &p),
          "IPv4 noninitial fragment parses");

    CHECK(p.fragmented == 1,
          "IPv4 noninitial fragment detected");

    CHECK(p.protocol == IPPROTO_UDP,
          "Fragment UDP protocol retained");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO),
          "Noninitial fragment suppresses UDP validity");

    CHECK(p.udp_src_port == 0 &&
          p.udp_dst_port == 0,
          "Fragment payload not interpreted as UDP");
}


static void test_ipv6_authentication_header(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f,
        321,
        ETH_P_IPV6);

    f.len = off + add_ipv6(
        f.data + off,
        IPPROTO_AH,
        12 + FIX_TCP_LEN);

    off += FIX_IPV6_LEN;

    off += add_ipv6_ah(
        f.data + off,
        IPPROTO_TCP);

    add_tcp(
        f.data + off,
        12345,
        443);

    CHECK(parse(&f, &p),
          "IPv6 Authentication Header parses");

    CHECK(p.protocol == IPPROTO_TCP,
          "IPv6 AH resolves terminal TCP");

    CHECK(p.vlan_id == 321,
          "IPv6 AH preserves VLAN");

    CHECK(p.address_family == 6,
          "IPv6 AH address family");

    CHECK(p.valid == PACKET_VALID_PROTO,
          "Standalone IPv6 AH protocol-only validity");

    CHECK(p.tcp_src_port == 0 &&
          p.tcp_dst_port == 0,
          "Standalone IPv6 AH suppresses TCP ports");
}

static void test_ipv6_atomic_fragment(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f,
        400,
        ETH_P_IPV6);

    f.len = off + add_ipv6(
        f.data + off,
        IPPROTO_FRAGMENT,
        8 + FIX_UDP_LEN);

    off += FIX_IPV6_LEN;

    /*
     * Atomic fragment:
     * offset zero and M flag zero.
     */
    off += add_ipv6_fragment(
        f.data + off,
        IPPROTO_UDP,
        0);

    add_udp(
        f.data + off,
        1234,
        53);

    CHECK(parse(&f, &p),
          "IPv6 atomic fragment parses");

    CHECK(p.fragmented == 0,
          "Atomic fragment not marked fragmented");

    CHECK(p.protocol == IPPROTO_UDP,
          "Atomic fragment terminal protocol");

    CHECK(p.vlan_id == 400,
          "Atomic fragment VLAN retained");

    CHECK(p.valid == PACKET_VALID_PROTO,
          "Atomic fragment protocol-only validity");
}

static void test_ipv6_noninitial_fragment(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f,
        401,
        ETH_P_IPV6);

    f.len = off + add_ipv6(
        f.data + off,
        IPPROTO_FRAGMENT,
        8 + 16);

    off += FIX_IPV6_LEN;

    /*
     * Noninitial fragment:
     * fragment offset is one.
     */
    off += add_ipv6_fragment(
        f.data + off,
        IPPROTO_UDP,
        0x0008);

    add_udp(
        f.data + off,
        5555,
        53);

    CHECK(parse(&f, &p),
          "IPv6 noninitial fragment parses");

    CHECK(p.fragmented == 1,
          "IPv6 noninitial fragment detected");

    CHECK(p.protocol == IPPROTO_UDP,
          "IPv6 fragment protocol retained");

    CHECK(p.vlan_id == 401,
          "IPv6 fragment VLAN retained");

    CHECK(p.valid == PACKET_VALID_PROTO,
          "IPv6 fragment protocol-only validity");

    CHECK(p.udp_src_port == 0 &&
          p.udp_dst_port == 0,
          "IPv6 fragment suppresses UDP ports");
}

static void test_ipv6_malformed_extension(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data,
        ETH_P_IPV6);

    f.len = off + add_ipv6(
        f.data + off,
        IPPROTO_HOPOPTS,
        8 + FIX_UDP_LEN);

    off += FIX_IPV6_LEN;

    unsigned char *ext = f.data + off;

    add_ipv6_ext(
        ext,
        IPPROTO_UDP);

    /*
     * Declares a 64-byte extension header,
     * but only 16 payload bytes exist.
     */
    ext[1] = 7;

    add_udp(
        ext + 8,
        1234,
        53);

    CHECK(!parse(&f, &p),
          "Malformed IPv6 extension length rejected");
}


static void test_truncated_tcp(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data,
        ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_TCP,
        10);

    CHECK(parse(&f, &p),
          "Truncated TCP retains IPv4 metadata");

    CHECK(p.protocol == IPPROTO_TCP,
          "Truncated TCP protocol retained");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO),
          "Truncated TCP ports unavailable");

    CHECK(p.tcp_src_port == 0 &&
          p.tcp_dst_port == 0,
          "Truncated TCP ports not extracted");
}

static void test_invalid_tcp_data_offset(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data,
        ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN);

    unsigned char *tcp =
        f.data + off + FIX_IPV4_LEN;

    add_tcp(tcp, 12345, 443);

    /*
     * Case A: TCP data offset declares
     * a 16-byte header.
     */
    tcp[12] = 0x40;

    CHECK(parse(&f, &p),
          "Invalid TCP offset retains IPv4 metadata");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO),
          "TCP offset below minimum suppresses ports");

    CHECK(p.tcp_src_port == 0 &&
          p.tcp_dst_port == 0,
          "Invalid TCP ports not extracted");

    memset(&p, 0, sizeof(p));

    /*
     * Case B: TCP data offset declares
     * a 60-byte header, exceeding payload.
     */
    tcp[12] = 0xf0;

    CHECK(parse(&f, &p),
          "Oversized TCP offset retains IPv4 metadata");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO),
          "Oversized TCP offset suppresses ports");
}

static void test_invalid_udp_length(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data,
        ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN);

    unsigned char *udp =
        f.data + off + FIX_IPV4_LEN;

    add_udp(udp, 1234, 53);

    /*
     * Case A: UDP length is smaller
     * than the eight-byte UDP header.
     */
    be16(udp + 4, 7);

    CHECK(parse(&f, &p),
          "Invalid UDP length retains IPv4 metadata");

    CHECK(p.protocol == IPPROTO_UDP,
          "Invalid UDP length retains protocol");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO),
          "UDP length below minimum suppresses ports");

    CHECK(p.udp_src_port == 0 &&
          p.udp_dst_port == 0,
          "Invalid UDP ports not extracted");

    memset(&p, 0, sizeof(p));

    /*
     * Case B: UDP length exceeds the
     * available IPv4 payload.
     */
    be16(udp + 4, 512);

    CHECK(parse(&f, &p),
          "Oversized UDP length retains IPv4 metadata");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO),
          "Oversized UDP length suppresses ports");
}


static void test_gre_inner_arp(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f, 701, ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN + FIX_ARP_LEN);

    off += FIX_IPV4_LEN;

    off += add_gre(
        f.data + off, 0, ETH_P_ARP);

    add_arp(f.data + off, 1);

    CHECK(parse(&f, &p),
          "GRE inner ARP parses");

    CHECK(p.event_type == PACKET_EVENT_TYPE_ARP,
          "GRE inner ARP event type");

    CHECK(p.vlan_id == 701 &&
          p.vlan_tag_count == 1,
          "GRE ARP preserves outer VLAN");

    CHECK(p.valid == 0,
          "GRE ARP exports VLAN only");

    CHECK(p.address_family == 0 &&
          p.protocol == 0,
          "GRE ARP clears outer IP metadata");

    CHECK(p.tcp_src_port == 0 &&
          p.tcp_dst_port == 0 &&
          p.udp_src_port == 0 &&
          p.udp_dst_port == 0,
          "GRE ARP has no transport metadata");
}

static void test_gre_inner_ipv6_tcp(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f, 702, ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN +
        FIX_IPV6_LEN +
        FIX_TCP_LEN);

    off += FIX_IPV4_LEN;

    off += add_gre(
        f.data + off, 0, ETH_P_IPV6);

    add_ipv6_addr(
        f.data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN,
        "2001:db8:1::100",
        "2001:db8:2::200");

    off += FIX_IPV6_LEN;

    add_tcp(f.data + off, 54321, 443);

    CHECK(parse(&f, &p),
          "GRE inner IPv6 TCP parses");

    CHECK(p.address_family == 6,
          "GRE inner IPv6 address family");

    CHECK(address_equals(
              p.src_addr,
              AF_INET6,
              "2001:db8:1::100"),
          "GRE inner IPv6 source");

    CHECK(address_equals(
              p.dst_addr,
              AF_INET6,
              "2001:db8:2::200"),
          "GRE inner IPv6 destination");

    CHECK(p.protocol == IPPROTO_TCP,
          "GRE inner IPv6 TCP protocol");

    CHECK(p.tcp_src_port == 54321 &&
          p.tcp_dst_port == 443,
          "GRE inner IPv6 TCP ports");

    CHECK(p.vlan_id == 702,
          "GRE inner IPv6 outer VLAN");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO |
           PACKET_VALID_TCP),
          "GRE inner IPv6 TCP validity");
}

static void test_gre_outer_ipv6(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f, 703, ETH_P_IPV6);

    f.len = off + add_ipv6(
        f.data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN +
        FIX_IPV4_LEN +
        FIX_UDP_LEN);

    off += FIX_IPV6_LEN;

    off += add_gre(
        f.data + off, 0, ETH_P_IP);

    add_ipv4_addr(
        f.data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN,
        "192.0.2.50",
        "198.51.100.60");

    off += FIX_IPV4_LEN;

    add_udp(f.data + off, 5353, 53);

    CHECK(parse(&f, &p),
          "GRE over outer IPv6 parses");

    CHECK(p.address_family == 4,
          "GRE over IPv6 uses inner family");

    CHECK(address_equals(
              p.src_addr,
              AF_INET,
              "192.0.2.50"),
          "GRE over IPv6 inner source");

    CHECK(address_equals(
              p.dst_addr,
              AF_INET,
              "198.51.100.60"),
          "GRE over IPv6 inner destination");

    CHECK(p.protocol == IPPROTO_UDP,
          "GRE over IPv6 inner protocol");

    CHECK(p.udp_src_port == 5353 &&
          p.udp_dst_port == 53,
          "GRE over IPv6 inner UDP ports");

    CHECK(p.vlan_id == 703 &&
          p.vlan_tag_count == 1,
          "GRE over IPv6 preserves outer VLAN");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO |
           PACKET_VALID_UDP),
          "GRE over IPv6 metadata validity");
}


static void check_gre_optional_fields(
    uint16_t flags,
    size_t expected_header_len)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f, 704, ETH_P_IP);

    size_t gre_len = gre_header_len(flags);

    CHECK(gre_len == expected_header_len,
          "GRE optional header length");

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_GRE,
        gre_len +
        FIX_IPV4_LEN +
        FIX_TCP_LEN);

    off += FIX_IPV4_LEN;

    off += add_gre(
        f.data + off,
        flags,
        ETH_P_IP);

    add_ipv4_addr(
        f.data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN,
        "192.0.2.80",
        "198.51.100.90");

    off += FIX_IPV4_LEN;

    add_tcp(f.data + off, 45678, 8443);

    CHECK(parse(&f, &p),
          "GRE optional fields parse");

    CHECK(p.protocol == IPPROTO_TCP,
          "GRE optional fields inner protocol");

    CHECK(address_equals(
              p.src_addr,
              AF_INET,
              "192.0.2.80"),
          "GRE optional fields inner source");

    CHECK(address_equals(
              p.dst_addr,
              AF_INET,
              "198.51.100.90"),
          "GRE optional fields inner destination");

    CHECK(p.tcp_src_port == 45678 &&
          p.tcp_dst_port == 8443,
          "GRE optional fields transport offset");

    CHECK(p.vlan_id == 704,
          "GRE optional fields preserve VLAN");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO |
           PACKET_VALID_TCP),
          "GRE optional fields validity");
}

static void test_gre_checksum(void)
{
    check_gre_optional_fields(
        FIX_GRE_CHECKSUM,
        8);
}

static void test_gre_sequence(void)
{
    check_gre_optional_fields(
        FIX_GRE_SEQUENCE,
        8);
}

static void test_gre_combined_optional_fields(void)
{
    check_gre_optional_fields(
        FIX_GRE_CHECKSUM |
        FIX_GRE_KEY |
        FIX_GRE_SEQUENCE,
        16);
}


static void test_gre_vlan_separation(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f, 705, ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN +
        FIX_ETH_LEN +
        FIX_VLAN_LEN +
        FIX_IPV4_LEN +
        FIX_UDP_LEN);

    off += FIX_IPV4_LEN;

    off += add_gre(
        f.data + off,
        0,
        ETH_P_TEB);

    off += add_eth(
        f.data + off,
        ETH_P_8021Q);

    off += add_vlan(
        f.data + off,
        999,
        ETH_P_IP);

    add_ipv4_addr(
        f.data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN,
        "192.0.2.70",
        "198.51.100.80");

    off += FIX_IPV4_LEN;

    add_udp(f.data + off, 12345, 53);

    CHECK(parse(&f, &p),
          "GRE inner VLAN parses");

    CHECK(p.vlan_id == 705,
          "GRE retains outer VLAN rather than inner");

    CHECK(p.vlan_tag_count == 1,
          "GRE inner VLAN excluded from outer count");

    CHECK(p.protocol == IPPROTO_UDP,
          "GRE inner VLAN UDP protocol");

    CHECK(p.udp_src_port == 12345 &&
          p.udp_dst_port == 53,
          "GRE inner VLAN UDP ports");

    CHECK(address_equals(
              p.src_addr,
              AF_INET,
              "192.0.2.70"),
          "GRE inner VLAN source address");

    CHECK(address_equals(
              p.dst_addr,
              AF_INET,
              "198.51.100.80"),
          "GRE inner VLAN destination address");

    CHECK(p.valid ==
          (PACKET_VALID_ADDR |
           PACKET_VALID_PROTO |
           PACKET_VALID_UDP),
          "GRE inner VLAN validity");
}


static void test_gre_truncated_base_header(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data, ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_GRE,
        3);

    CHECK(!parse(&f, &p),
          "Truncated GRE base header rejected");
}

static void test_gre_truncated_optional_header(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data, ETH_P_IP);

    /*
     * GRE key flag requires an additional
     * four bytes, but only two are available.
     */
    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN + 2);

    off += FIX_IPV4_LEN;

    be16(f.data + off, FIX_GRE_KEY);
    be16(f.data + off + 2, ETH_P_IP);
    be16(f.data + off + 4, 0x1234);

    CHECK(!parse(&f, &p),
          "Truncated GRE optional header rejected");
}

static void test_gre_unsupported_version(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data, ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN + FIX_IPV4_LEN);

    off += FIX_IPV4_LEN;

    /*
     * GRE version 1 is not supported
     * by the current version-0 parser.
     */
    off += add_gre(
        f.data + off,
        0x0001,
        ETH_P_IP);

    add_ipv4(
        f.data + off,
        IPPROTO_ICMP,
        0);

    CHECK(!parse(&f, &p),
          "Unsupported GRE version rejected");
}

static void test_gre_routing_flag(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_eth(
        f.data, ETH_P_IP);

    f.len = off + add_ipv4(
        f.data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN + FIX_IPV4_LEN);

    off += FIX_IPV4_LEN;

    off += add_gre(
        f.data + off,
        FIX_GRE_ROUTING,
        ETH_P_IP);

    add_ipv4(
        f.data + off,
        IPPROTO_ICMP,
        0);

    CHECK(!parse(&f, &p),
          "Unsupported GRE routing flag rejected");
}

static void test_gre_fragmented_outer_packet(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f, 706, ETH_P_IP);

    unsigned char *ip = f.data + off;

    f.len = off + add_ipv4(
        ip,
        IPPROTO_GRE,
        FIX_GRE_LEN +
        FIX_IPV4_LEN +
        FIX_UDP_LEN);

    /*
     * Case A: first fragment with
     * More Fragments flag enabled.
     */
    be16(ip + 6, 0x2000);

    off += FIX_IPV4_LEN;

    off += add_gre(
        f.data + off,
        0,
        ETH_P_IP);

    add_ipv4(
        f.data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN);

    off += FIX_IPV4_LEN;

    add_udp(f.data + off, 1234, 53);

    CHECK(!parse(&f, &p),
          "Fragmented outer GRE rejected");

    memset(&p, 0, sizeof(p));

    /*
     * Case B: noninitial fragment.
     */
    be16(ip + 6, 0x0001);

    CHECK(!parse(&f, &p),
          "Noninitial outer GRE fragment rejected");
}


static void test_truncated_arp(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f, 707, ETH_P_ARP);

    add_arp(f.data + off, 1);

    f.len = off + FIX_ARP_LEN - 1;

    CHECK(!parse(&f, &p),
          "Truncated ARP rejected");
}

static void test_invalid_arp_address_lengths(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f, 708, ETH_P_ARP);

    f.len = off + add_arp(
        f.data + off, 1);

    unsigned char *arp = f.data + off;

    /*
     * Case A: invalid Ethernet
     * hardware address length.
     */
    arp[4] = 5;

    CHECK(!parse(&f, &p),
          "Invalid ARP hardware length rejected");

    memset(&p, 0, sizeof(p));

    /*
     * Case B: invalid IPv4
     * protocol address length.
     */
    arp[4] = 6;
    arp[5] = 16;

    CHECK(!parse(&f, &p),
          "Invalid ARP protocol length rejected");

    memset(&p, 0, sizeof(p));

    /*
     * Case C: unsupported hardware type.
     */
    arp[5] = 4;
    be16(arp, 2);

    CHECK(!parse(&f, &p),
          "Unsupported ARP hardware type rejected");

    memset(&p, 0, sizeof(p));

    /*
     * Case D: unsupported protocol type.
     */
    be16(arp, 1);
    be16(arp + 2, ETH_P_IPV6);

    CHECK(!parse(&f, &p),
          "Unsupported ARP protocol type rejected");
}

static void test_ipv6_no_next_header(void)
{
    struct frame f = {0};
    struct parsed_packet p = {0};

    size_t off = add_vlan_eth(
        &f, 709, ETH_P_IPV6);

    f.len = off + add_ipv6(
        f.data + off,
        IPPROTO_NONE,
        0);

    CHECK(parse(&f, &p),
          "IPv6 No Next Header parses");

    CHECK(p.protocol == IPPROTO_NONE,
          "IPv6 protocol 59 retained");

    CHECK(p.protocol_kind ==
          PACKET_PROTOCOL_KIND_IPPROTO,
          "IPv6 No Next Header protocol kind");

    CHECK(p.address_family == 6,
          "IPv6 No Next Header address family");

    CHECK(p.pkt_len == FIX_IPV6_LEN,
          "IPv6 zero payload packet length");

    CHECK(p.vlan_id == 709 &&
          p.vlan_tag_count == 1,
          "IPv6 No Next Header VLAN");

    CHECK(p.valid == PACKET_VALID_PROTO,
          "IPv6 No Next Header protocol validity");

    CHECK(p.tcp_src_port == 0 &&
          p.tcp_dst_port == 0 &&
          p.udp_src_port == 0 &&
          p.udp_dst_port == 0,
          "IPv6 No Next Header has no ports");
}

int main(void)
{
    /*
     * Stage 4.0
     * Original regression tests (11).
     */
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

    /*
     * Stage 4.1
     * Metadata and boundary tests (7).
     */
    test_vlan_zero();
    test_qinq();
    test_tcp_zero_port();
    test_udp_zero_port();
    test_gre_distinct_addresses();
    test_ipv6_six_extensions();
    test_ipv6_seven_extensions();

    /*
     * Stage 4.2
     * Malformed packets and fragmentation (16).
     */
    test_truncated_ethernet();
    test_excessive_vlan_depth();

    test_truncated_ipv4();
    test_ipv4_icmp();
    test_ipv4_options();
    test_ipv4_invalid_ihl();
    test_ipv4_invalid_total_length();

    test_ipv4_first_fragment();
    test_ipv4_noninitial_fragment();

    test_ipv6_authentication_header();
    test_ipv6_atomic_fragment();
    test_ipv6_noninitial_fragment();
    test_ipv6_malformed_extension();

    test_truncated_tcp();
    test_invalid_tcp_data_offset();
    test_invalid_udp_length();

    /*
     * Stage 4.3
     * GRE and remaining edge cases (15).
     */
    test_gre_inner_arp();
    test_gre_inner_ipv6_tcp();
    test_gre_outer_ipv6();

    test_gre_checksum();
    test_gre_sequence();
    test_gre_combined_optional_fields();

    test_gre_vlan_separation();

    test_gre_truncated_base_header();
    test_gre_truncated_optional_header();
    test_gre_unsupported_version();
    test_gre_routing_flag();
    test_gre_fragmented_outer_packet();

    test_truncated_arp();
    test_invalid_arp_address_lengths();
    test_ipv6_no_next_header();

    /*
     * Report results.
     */
    if (failures) {
        fprintf(
            stderr,
            "FAILED: %d C packet-parser checks\n",
            failures);

        return EXIT_FAILURE;
    }

    printf(
        "PASS: 49 packet-parser scenarios; "
        "packet_event ABI v%d is %zu bytes.\n",
        PACKET_EVENT_ABI_VERSION,
        sizeof(struct packet_event));

    return EXIT_SUCCESS;
}
