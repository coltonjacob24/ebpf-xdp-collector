#ifndef PACKET_FIXTURES_H
#define PACKET_FIXTURES_H

#include <arpa/inet.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include <linux/if_ether.h>

#ifndef ETH_P_TEB
#define ETH_P_TEB 0x6558
#endif

#define FIXTURE_CAPACITY 2048

#define FIX_ETH_LEN  14
#define FIX_VLAN_LEN 4
#define FIX_IPV4_LEN 20
#define FIX_IPV6_LEN 40
#define FIX_TCP_LEN  20
#define FIX_UDP_LEN  8
#define FIX_ARP_LEN  28
#define FIX_GRE_LEN  4

#define FIX_GRE_CHECKSUM 0x8000
#define FIX_GRE_ROUTING  0x4000
#define FIX_GRE_KEY      0x2000
#define FIX_GRE_SEQUENCE 0x1000

struct frame {
    unsigned char data[FIXTURE_CAPACITY];
    size_t len;
};

/*
 * Network-byte-order integer writers.
 */
static inline void be16(
    unsigned char *p,
    uint16_t value)
{
    p[0] = (unsigned char)(value >> 8);
    p[1] = (unsigned char)value;
}

static inline void be32(
    unsigned char *p,
    uint32_t value)
{
    p[0] = (unsigned char)(value >> 24);
    p[1] = (unsigned char)(value >> 16);
    p[2] = (unsigned char)(value >> 8);
    p[3] = (unsigned char)value;
}

/*
 * Reset a complete packet fixture.
 */
static inline void reset_frame(struct frame *f)
{
    memset(f, 0, sizeof(*f));
}

/*
 * Ethernet header.
 */
static inline size_t add_eth(
    unsigned char *p,
    uint16_t ether_type)
{
    memset(p, 0, FIX_ETH_LEN);

    const unsigned char dst[6] = {
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02
    };

    const unsigned char src[6] = {
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01
    };

    memcpy(p, dst, 6);
    memcpy(p + 6, src, 6);

    be16(p + 12, ether_type);

    return FIX_ETH_LEN;
}

/*
 * Individual VLAN header.
 */
static inline size_t add_vlan(
    unsigned char *p,
    uint16_t vlan,
    uint16_t ether_type)
{
    be16(p, vlan & 0x0fff);
    be16(p + 2, ether_type);

    return FIX_VLAN_LEN;
}

/*
 * Ethernet with one VLAN tag.
 */
static inline size_t add_vlan_eth(
    struct frame *f,
    uint16_t vlan,
    uint16_t ether_type)
{
    size_t off = add_eth(
        f->data,
        ETH_P_8021Q);

    off += add_vlan(
        f->data + off,
        vlan,
        ether_type);

    return off;
}

/*
 * Ethernet with two VLAN tags.
 */
static inline size_t add_qinq_eth(
    struct frame *f,
    uint16_t outer_vlan,
    uint16_t inner_vlan,
    uint16_t ether_type)
{
    size_t off = add_eth(
        f->data,
        ETH_P_8021AD);

    off += add_vlan(
        f->data + off,
        outer_vlan,
        ETH_P_8021Q);

    off += add_vlan(
        f->data + off,
        inner_vlan,
        ether_type);

    return off;
}

/*
 * IPv4 header with configurable addresses.
 */
static inline size_t add_ipv4_addr(
    unsigned char *p,
    uint8_t proto,
    uint16_t payload_len,
    const char *src,
    const char *dst)
{
    memset(p, 0, FIX_IPV4_LEN + payload_len);

    p[0] = 0x45;
    p[8] = 64;
    p[9] = proto;

    be16(p + 2, FIX_IPV4_LEN + payload_len);

    inet_pton(AF_INET, src, p + 12);
    inet_pton(AF_INET, dst, p + 16);

    return FIX_IPV4_LEN + payload_len;
}

/*
 * IPv4 header with default test addresses.
 */
static inline size_t add_ipv4(
    unsigned char *p,
    uint8_t proto,
    uint16_t payload_len)
{
    return add_ipv4_addr(
        p,
        proto,
        payload_len,
        "192.0.2.10",
        "198.51.100.20");
}

/*
 * IPv6 header with configurable addresses.
 */
static inline size_t add_ipv6_addr(
    unsigned char *p,
    uint8_t next,
    uint16_t payload_len,
    const char *src,
    const char *dst)
{
    memset(p, 0, FIX_IPV6_LEN + payload_len);

    p[0] = 0x60;
    p[6] = next;
    p[7] = 64;

    be16(p + 4, payload_len);

    inet_pton(AF_INET6, src, p + 8);
    inet_pton(AF_INET6, dst, p + 24);

    return FIX_IPV6_LEN + payload_len;
}

/*
 * IPv6 header with default test addresses.
 */
static inline size_t add_ipv6(
    unsigned char *p,
    uint8_t next,
    uint16_t payload_len)
{
    return add_ipv6_addr(
        p,
        next,
        payload_len,
        "2001:db8::10",
        "2001:db8::20");
}

/*
 * Eight-byte IPv6 options or routing header.
 */
static inline size_t add_ipv6_ext(
    unsigned char *p,
    uint8_t next)
{
    memset(p, 0, 8);

    p[0] = next;
    p[1] = 0;

    return 8;
}

/*
 * IPv6 Fragment header.
 */
static inline size_t add_ipv6_fragment(
    unsigned char *p,
    uint8_t next,
    uint16_t fragment_flags)
{
    memset(p, 0, 8);

    p[0] = next;

    be16(p + 2, fragment_flags);
    be32(p + 4, 0x12345678);

    return 8;
}

/*
 * IPv6 Authentication Header.
 */
static inline size_t add_ipv6_ah(
    unsigned char *p,
    uint8_t next)
{
    memset(p, 0, 12);

    p[0] = next;
    p[1] = 1;

    be32(p + 4, 0x12345678);
    be32(p + 8, 1);

    return 12;
}

/*
 * TCP header.
 */
static inline void add_tcp(
    unsigned char *p,
    uint16_t src,
    uint16_t dst)
{
    memset(p, 0, FIX_TCP_LEN);

    be16(p, src);
    be16(p + 2, dst);

    p[12] = 0x50;
    p[13] = 0x02;

    be16(p + 14, 65535);
}

/*
 * UDP header.
 */
static inline void add_udp(
    unsigned char *p,
    uint16_t src,
    uint16_t dst)
{
    memset(p, 0, FIX_UDP_LEN);

    be16(p, src);
    be16(p + 2, dst);
    be16(p + 4, FIX_UDP_LEN);
}

/*
 * Ethernet/IPv4 ARP header.
 */
static inline size_t add_arp(
    unsigned char *p,
    uint16_t operation)
{
    memset(p, 0, FIX_ARP_LEN);

    be16(p, 1);
    be16(p + 2, ETH_P_IP);

    p[4] = 6;
    p[5] = 4;

    be16(p + 6, operation);

    p[8] = 0x02;
    p[13] = 0x01;

    inet_pton(AF_INET, "192.0.2.10", p + 14);
    inet_pton(AF_INET, "192.0.2.20", p + 24);

    return FIX_ARP_LEN;
}

/*
 * Calculate the GRE header length.
 */
static inline size_t gre_header_len(uint16_t flags)
{
    size_t len = FIX_GRE_LEN;

    if (flags & FIX_GRE_CHECKSUM)
        len += 4;

    if (flags & FIX_GRE_KEY)
        len += 4;

    if (flags & FIX_GRE_SEQUENCE)
        len += 4;

    return len;
}

/*
 * GRE header with optional checksum,
 * key and sequence fields.
 */
static inline size_t add_gre(
    unsigned char *p,
    uint16_t flags,
    uint16_t ether_type)
{
    size_t len = gre_header_len(flags);
    size_t off = FIX_GRE_LEN;

    memset(p, 0, len);

    be16(p, flags);
    be16(p + 2, ether_type);

    if (flags & FIX_GRE_CHECKSUM) {
        be16(p + off, 0);
        be16(p + off + 2, 0);

        off += 4;
    }

    if (flags & FIX_GRE_KEY) {
        be32(p + off, 0x12345678);

        off += 4;
    }

    if (flags & FIX_GRE_SEQUENCE) {
        be32(p + off, 1);

        off += 4;
    }

    return len;
}

/*
 * Compare extracted IPv4 or IPv6 addresses.
 */
static inline int address_equals(
    const unsigned char *actual,
    int family,
    const char *expected)
{
    unsigned char address[16] = {0};

    if (inet_pton(family, expected, address) != 1)
        return 0;

    return memcmp(actual, address, 16) == 0;
}

#endif
