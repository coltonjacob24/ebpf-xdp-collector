#include <arpa/inet.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include "xdp_collector.h"
#include "packet_parser.h"

#define CAP 128

static int failures;

#define CHECK(c, msg) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL: %s\n", msg); \
        failures++; \
    } \
} while (0)

/* Verify the exact C-to-Go event layout. */

_Static_assert(
    sizeof(struct packet_event) == 32,
    "packet_event must remain 32 bytes"
);

_Static_assert(
    offsetof(struct packet_event, timestamp_ns) == 0,
    "timestamp offset"
);

_Static_assert(
    offsetof(struct packet_event, src_ip) == 8,
    "src_ip offset"
);

_Static_assert(
    offsetof(struct packet_event, dst_ip) == 12,
    "dst_ip offset"
);

_Static_assert(
    offsetof(struct packet_event, src_port) == 16,
    "src_port offset"
);

_Static_assert(
    offsetof(struct packet_event, dst_port) == 18,
    "dst_port offset"
);

_Static_assert(
    offsetof(struct packet_event, protocol) == 20,
    "protocol offset"
);

_Static_assert(
    offsetof(struct packet_event, pad0) == 21,
    "pad0 offset"
);

_Static_assert(
    offsetof(struct packet_event, pkt_len) == 22,
    "pkt_len offset"
);

_Static_assert(
    offsetof(struct packet_event, ifindex) == 24,
    "ifindex offset changed"
);

_Static_assert(
    offsetof(struct packet_event, vlan_id) == 28,
    "vlan_id offset changed"
);

_Static_assert(
    offsetof(struct packet_event, vlan_tag_count) == 30,
    "vlan_tag_count offset changed"
);

_Static_assert(
    offsetof(struct packet_event, pad) == 31,
    "pad offset changed"
);

struct frame {
    unsigned char data[CAP];
    size_t len;
};

static void init_frame(
    struct frame *f,
    unsigned char proto,
    unsigned short l4len
)
{
    memset(f, 0, sizeof(*f));

    struct ethhdr *eth =
        (struct ethhdr *)f->data;

    eth->h_proto = htons(ETH_P_IP);

    struct iphdr *ip =
        (struct iphdr *)(f->data + sizeof(*eth));

    ip->version = 4;
    ip->ihl = 5;
    ip->ttl = 64;
    ip->protocol = proto;

    ip->tot_len = htons(
        (unsigned short)(20 + l4len)
    );

    ip->saddr = inet_addr("192.168.1.10");
    ip->daddr = inet_addr("10.0.0.5");

    f->len = sizeof(*eth) + 20 + l4len;
}

static void write_be16(unsigned char *dst, unsigned short value)
{
    value = htons(value);
    memcpy(dst, &value, sizeof(value));
}

/*
 * Build an Ethernet frame with up to two VLAN headers.
 * tag_protocols identifies each VLAN header's EtherType.
 * tag_tcis contains each corresponding VLAN TCI.
 */
static void init_tagged_frame(
    struct frame *f,
    const unsigned short *tag_protocols,
    const unsigned short *tag_tcis,
    size_t tag_count,
    unsigned short inner_proto
)
{
    memset(f, 0, sizeof(*f));

    if (tag_count > 2)
        return;

    struct ethhdr *eth = (struct ethhdr *)f->data;

    eth->h_proto = htons(
        tag_count ? tag_protocols[0] : inner_proto
    );

    size_t offset = sizeof(struct ethhdr);

    for (size_t i = 0; i < tag_count; i++) {
        write_be16(f->data + offset, tag_tcis[i]);

        unsigned short next_proto =
            (i + 1 < tag_count)
                ? tag_protocols[i + 1]
                : inner_proto;

        write_be16(f->data + offset + 2, next_proto);

        offset += 4;
    }

    struct iphdr *ip = (struct iphdr *)(f->data + offset);

    ip->version = 4;
    ip->ihl = 5;
    ip->ttl = 64;
    ip->protocol = IPPROTO_ICMP;
    ip->tot_len = htons(28);
    ip->saddr = inet_addr("192.168.1.10");
    ip->daddr = inet_addr("10.0.0.5");

    f->len = offset + 20 + 8;
}

static int parse(
    struct frame *f,
    struct parsed_packet *p
)
{
    return parse_ipv4_packet(
        f->data,
        f->data + f->len,
        p
    );
}

/* Test 1: TCP */

static void test_tcp(void)
{
    struct frame f;

    init_frame(
        &f,
        IPPROTO_TCP,
        sizeof(struct tcphdr)
    );

    struct tcphdr *t =
        (struct tcphdr *)(
            f.data +
            sizeof(struct ethhdr) +
            20
        );

    t->source = htons(54321);
    t->dest = htons(443);
    t->doff = 5;

    struct parsed_packet p = {0};

    CHECK(parse(&f, &p), "TCP packet should parse");

    CHECK(
        p.src_ip == inet_addr("192.168.1.10"),
        "TCP source IP"
    );

    CHECK(
        p.dst_ip == inet_addr("10.0.0.5"),
        "TCP destination IP"
    );

    CHECK(
        p.src_port == 54321 &&
        p.dst_port == 443,
        "TCP ports"
    );

    CHECK(
        p.protocol == IPPROTO_TCP &&
        p.pkt_len == 40,
        "TCP protocol/length"
    );
}

/* Test 2: UDP */

static void test_udp(void)
{
    struct frame f;

    init_frame(
        &f,
        IPPROTO_UDP,
        sizeof(struct udphdr)
    );

    struct udphdr *u =
        (struct udphdr *)(
            f.data +
            sizeof(struct ethhdr) +
            20
        );

    u->source = htons(5353);
    u->dest = htons(53);
    u->len = htons(8);

    struct parsed_packet p = {0};

    CHECK(parse(&f, &p), "UDP packet should parse");

    CHECK(
        p.src_port == 5353 &&
        p.dst_port == 53,
        "UDP ports"
    );

    CHECK(
        p.protocol == IPPROTO_UDP &&
        p.pkt_len == 28,
        "UDP protocol/length"
    );
}

/* Test 3: ICMP */

static void test_icmp_zero_ports(void)
{
    struct frame f;

    init_frame(&f, IPPROTO_ICMP, 8);

    struct parsed_packet p = {0};

    CHECK(parse(&f, &p), "ICMP packet should parse");

    CHECK(
        p.src_port == 0 &&
        p.dst_port == 0,
        "ICMP ports must be zero"
    );
}

/* Test 4: Non-IPv4 */

static void test_non_ipv4_ignored(void)
{
    struct frame f = {0};

    f.len = sizeof(struct ethhdr);

    ((struct ethhdr *)f.data)->h_proto =
        htons(ETH_P_ARP);

    struct parsed_packet p = {0};

    CHECK(
        !parse(&f, &p),
        "ARP must be ignored"
    );
}

/* Test 5: Truncated Ethernet header */

static void test_truncated_ethernet_ignored(void)
{
    struct frame f = {0};

    f.len = sizeof(struct ethhdr) - 1;

    struct parsed_packet p = {0};

    CHECK(
        !parse(&f, &p),
        "truncated Ethernet header must be ignored"
    );
}

/* Test 6: Invalid IPv4 header length */

static void test_bad_ihl_ignored(void)
{
    struct frame f;

    init_frame(&f, IPPROTO_ICMP, 8);

    ((struct iphdr *)(
        f.data + sizeof(struct ethhdr)
    ))->ihl = 4;

    struct parsed_packet p = {0};

    CHECK(
        !parse(&f, &p),
        "IHL below 5 must be ignored"
    );
}

/* Test 7: Invalid IPv4 total length */

static void test_bad_total_length_ignored(void)
{
    struct frame f;

    init_frame(&f, IPPROTO_ICMP, 8);

    ((struct iphdr *)(
        f.data + sizeof(struct ethhdr)
    ))->tot_len = htons(19);

    struct parsed_packet p = {0};

    CHECK(
        !parse(&f, &p),
        "IP total length below header size must be ignored"
    );
}

/* Test 8: Truncated IP packet */

static void test_truncated_ip_ignored(void)
{
    struct frame f;

    init_frame(
        &f,
        IPPROTO_TCP,
        sizeof(struct tcphdr)
    );

    f.len--;

    struct parsed_packet p = {0};

    CHECK(
        !parse(&f, &p),
        "truncated IP packet must be ignored"
    );
}

/* Test 9: IPv4 fragments */

static void test_fragments_have_zero_ports(void)
{
    struct frame f;

    init_frame(
        &f,
        IPPROTO_TCP,
        sizeof(struct tcphdr)
    );

    ((struct iphdr *)(
        f.data + sizeof(struct ethhdr)
    ))->frag_off = htons(0x2000);

    struct tcphdr *t =
        (struct tcphdr *)(
            f.data +
            sizeof(struct ethhdr) +
            20
        );

    t->source = htons(1000);
    t->dest = htons(2000);
    t->doff = 5;

    struct parsed_packet p = {0};

    CHECK(
        parse(&f, &p),
        "fragment should still produce IPv4 metadata"
    );

    CHECK(
        p.src_port == 0 &&
        p.dst_port == 0,
        "fragment ports must be zero"
    );
}

/* Test 10: Invalid TCP data offset */

static void test_bad_tcp_data_offset_zero_ports(void)
{
    struct frame f;

    init_frame(
        &f,
        IPPROTO_TCP,
        sizeof(struct tcphdr)
    );

    struct tcphdr *t =
        (struct tcphdr *)(
            f.data +
            sizeof(struct ethhdr) +
            20
        );

    t->source = htons(1000);
    t->dest = htons(2000);
    t->doff = 4;

    struct parsed_packet p = {0};

    CHECK(
        parse(&f, &p),
        "bad TCP offset should not discard IPv4 metadata"
    );

    CHECK(
        p.src_port == 0 &&
        p.dst_port == 0,
        "invalid TCP offset ports must be zero"
    );
}

/* Test 11: Untagged packet has no VLAN metadata */

static void test_untagged_vlan_metadata(void)
{
    struct frame f;
    init_frame(&f, IPPROTO_ICMP, 8);

    struct parsed_packet p = {0};

    CHECK(parse(&f, &p), "untagged packet should parse");

    CHECK(
        p.vlan_id == 0 && p.vlan_tag_count == 0,
        "untagged packet must have zero VLAN metadata"
    );
}

/* Test 12: Single 802.1Q tag */

static void test_vlan_8021q(void)
{
    struct frame f;

    const unsigned short protocols[] = { ETH_P_8021Q };
    const unsigned short tcis[] = { 100 };

    init_tagged_frame(
        &f, protocols, tcis, 1, ETH_P_IP
    );

    struct parsed_packet p = {0};

    CHECK(parse(&f, &p), "802.1Q packet should parse");

    CHECK(
        p.vlan_id == 100 && p.vlan_tag_count == 1,
        "802.1Q VLAN metadata"
    );
}

/* Test 13: Single 802.1ad tag */

static void test_vlan_8021ad(void)
{
    struct frame f;

    const unsigned short protocols[] = { ETH_P_8021AD };
    const unsigned short tcis[] = { 100 };

    init_tagged_frame(
        &f, protocols, tcis, 1, ETH_P_IP
    );

    struct parsed_packet p = {0};

    CHECK(parse(&f, &p), "802.1ad packet should parse");

    CHECK(
        p.vlan_id == 100 && p.vlan_tag_count == 1,
        "802.1ad VLAN metadata"
    );
}

/* Test 14: QinQ uses the innermost VLAN ID */

static void test_vlan_qinq(void)
{
    struct frame f;

    const unsigned short protocols[] = {
        ETH_P_8021AD,
        ETH_P_8021Q
    };

    const unsigned short tcis[] = {
        100,
        200
    };

    init_tagged_frame(
        &f, protocols, tcis, 2, ETH_P_IP
    );

    struct parsed_packet p = {0};

    CHECK(parse(&f, &p), "QinQ packet should parse");

    CHECK(
        p.vlan_id == 200 && p.vlan_tag_count == 2,
        "QinQ must report innermost VLAN ID and two tags"
    );
}

/* Test 15: Truncated VLAN header */

static void test_truncated_vlan_header(void)
{
    struct frame f = {0};

    struct ethhdr *eth = (struct ethhdr *)f.data;
    eth->h_proto = htons(ETH_P_8021Q);

    /* Only two bytes of the required four-byte VLAN header. */
    f.len = sizeof(struct ethhdr) + 2;

    struct parsed_packet p = {0};

    CHECK(
        !parse(&f, &p),
        "truncated VLAN header must be ignored"
    );
}

/* Test 16: Unsupported inner EtherType */

static void test_vlan_unsupported_inner_protocol(void)
{
    struct frame f;

    const unsigned short protocols[] = { ETH_P_8021Q };
    const unsigned short tcis[] = { 100 };

    init_tagged_frame(
        &f, protocols, tcis, 1, ETH_P_ARP
    );

    struct parsed_packet p = {0};

    CHECK(
        !parse(&f, &p),
        "VLAN packet with ARP inner protocol must be ignored"
    );
}

int main(void)
{
    test_tcp();
    test_udp();
    test_icmp_zero_ports();
    test_non_ipv4_ignored();
    test_truncated_ethernet_ignored();
    test_bad_ihl_ignored();
    test_bad_total_length_ignored();
    test_truncated_ip_ignored();
    test_fragments_have_zero_ports();
    test_bad_tcp_data_offset_zero_ports();
    test_untagged_vlan_metadata();
    test_vlan_8021q();
    test_vlan_8021ad();
    test_vlan_qinq();
    test_truncated_vlan_header();
    test_vlan_unsupported_inner_protocol();

    if (failures) {
        fprintf(
            stderr,
            "%d C test(s) failed\n",
            failures
        );

        return EXIT_FAILURE;
    }

    puts(
        "PASS: 16 C packet-parser cases; "
        "packet_event layout is 32 bytes."
    );

    return EXIT_SUCCESS;
}
