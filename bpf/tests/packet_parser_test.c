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

int main(void)
{
    /* Original regression tests. */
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

    /* Stage 4.1 regression tests. */
    test_vlan_zero();
    test_qinq();
    test_tcp_zero_port();
    test_udp_zero_port();
    test_gre_distinct_addresses();
    test_ipv6_six_extensions();
    test_ipv6_seven_extensions();

    if (failures) {
        fprintf(
            stderr,
            "FAILED: %d C packet-parser checks\n",
            failures);

        return EXIT_FAILURE;
    }

    printf(
        "PASS: 18 packet-parser scenarios; "
        "packet_event ABI v%d is %zu bytes.\n",
        PACKET_EVENT_ABI_VERSION,
        sizeof(struct packet_event));

    return EXIT_SUCCESS;
}
