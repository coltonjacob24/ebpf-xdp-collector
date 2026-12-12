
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
#define MAX_IPV6_EXT_HEADERS 6
#define MAX_PACKET_PARSE_OFFSET 32767U

#define INLINE static __inline__ __attribute__((always_inline))

/*
 * Packet header structures.
 */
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

/*
 * Intermediate packet metadata.
 *
 * This structure is internal to the parser and
 * is not the ring-buffer event ABI.
 */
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

    /* Parser-only fragmentation state. */
    __u8 fragmented;
};

/*
 * Physical packet bounds check.
 *
 * Logical protocol boundaries are tracked
 * separately using scalar remaining lengths.
 */
#define HAS(p, n) ((p) + (n) <= end)

/*
 * Alignment-safe, big-endian 16-bit read.
 */
INLINE __u32 read16(const __u8 *p)
{
    return ((__u32)p[0] << 8) | p[1];
}

/*
 * Recognize supported VLAN EtherTypes.
 */
INLINE int is_vlan(__u32 t)
{
    return t == ETH_P_8021Q ||
           t == ETH_P_8021AD;
}

/*
 * Recognize supported IPv6 extension headers.
 *
 * 0   = Hop-by-Hop Options
 * 43  = Routing
 * 44  = Fragment
 * 51  = Authentication Header
 * 60  = Destination Options
 * 135 = Mobility
 */
INLINE int is_ext(__u32 n)
{
    return n == 0   ||
           n == 43  ||
           n == 44  ||
           n == 51  ||
           n == 60  ||
           n == 135;
}

/*
 * IPv6 extension-header traversal context.
 *
 * The callback advances scalar packet offsets
 * rather than carrying an advancing packet pointer.
 */
struct ipv6_walk_context {
    void *xdp_ctx;

    const __u8 *data;
    const __u8 *data_end;

    __u32 offset;
    __u32 remaining;
    __u32 next;

    __u8 fragmented;
    __u8 failed;
};

/*
 * Process one IPv6 extension header.
 *
 * Return values:
 *   0 = continue iteration
 *   1 = stop iteration
 *
 * walk->failed indicates a parsing failure.
 */
static long ipv6_walk_step(__u32 index, void *opaque)
{
    struct ipv6_walk_context *walk = opaque;

    __u8 hdr[8] = {};

    __u32 old;
    __u32 hlen;
    __u32 frag;

    (void)index;

    /*
     * Stop when a terminal protocol is reached.
     */
    if (!is_ext(walk->next))
        return 1;

    /*
     * All supported extension headers require
     * at least eight accessible bytes.
     */
    if (walk->remaining < sizeof(hdr))
        goto fail;

#ifdef __BPF__

    /*
     * Kernel-side packet access using a scalar
     * offset and a fixed-size stack buffer.
     */
    if (bpf_xdp_load_bytes(
            walk->xdp_ctx,
            walk->offset,
            hdr,
            sizeof(hdr)) < 0)
        goto fail;

#else

    /*
     * Host-side equivalent for unit testing.
     */
    if (walk->offset >
        (__u64)(walk->data_end - walk->data))
        goto fail;

    if ((__u64)(walk->data_end - walk->data)
        - walk->offset < sizeof(hdr))
        goto fail;

    __builtin_memcpy(
        hdr,
        walk->data + walk->offset,
        sizeof(hdr));

#endif

    old = walk->next;
    walk->next = hdr[0];

    /*
     * IPv6 Fragment header.
     *
     * Fragment headers are always eight bytes.
     */
    if (old == 44) {
        frag = read16(hdr + 2);

        walk->fragmented |=
            (frag & 0xfff9) != 0;

        walk->offset += 8;
        walk->remaining -= 8;

        /*
         * Noninitial fragments do not contain
         * a complete transport header.
         */
        if (frag & 0xfff8)
            return 1;

        return 0;
    }

    /*
     * Authentication Header uses four-byte units.
     *
     * Other supported extension headers use
     * eight-byte units.
     */
    if (old == 51) {
        hlen = ((__u32)hdr[1] + 2) * 4;

        if (hlen < 12)
            goto fail;
    } else {
        hlen = ((__u32)hdr[1] + 1) * 8;
    }

    /*
     * Validate the extension length against
     * the logical IPv6 payload boundary.
     */
    if (hlen > walk->remaining)
        goto fail;

    walk->offset += hlen;
    walk->remaining -= hlen;

    return 0;

fail:
    walk->failed = 1;
    return 1;
}

/*
 * Main packet parser.
 *
 * Supported paths:
 *
 *   Ethernet -> IPv4
 *   Ethernet -> IPv6
 *   Ethernet -> ARP
 *
 *   Ethernet -> VLAN -> IPv4
 *   Ethernet -> VLAN -> IPv6
 *   Ethernet -> VLAN -> ARP
 *
 *   Ethernet -> IPv4 -> GRE -> inner protocol
 *   Ethernet -> IPv6 -> GRE -> inner protocol
 *
 * GRE decapsulation preserves the outer VLAN ID
 * and extracts metadata from the inner packet.
 */
INLINE int parse_packet_ctx(
    void *xdp_ctx,
    void *data,
    void *data_end,
    struct parsed_packet *out)
{
    __u8 *p = data;
    __u8 *end = data_end;

    __u32 remaining = (__u64)(end - p);

    __u32 type = 0;
    __u32 next = 0;
    __u32 len = 0;
    __u32 hlen = 0;

    __u8 fragmented = 0;

    int inner = 0;

    /*
     * ------------------------------------------------
     * Outer Ethernet header
     * ------------------------------------------------
     */
    if (remaining < 14 || !HAS(p, 14))
        return 0;

    type = read16(p + 12);

    p += 14;
    remaining -= 14;

    /*
     * ------------------------------------------------
     * Outer VLAN headers
     * ------------------------------------------------
     */
#pragma clang loop unroll(disable)
    for (int i = 0; i < MAX_VLAN_TAGS; i++) {

        if (!is_vlan(type))
            break;

        if (remaining < 4 || !HAS(p, 4))
            return 0;

        out->vlan_id = read16(p) & 4095;
        out->vlan_tag_count++;

        type = read16(p + 2);

        p += 4;
        remaining -= 4;
    }

    /*
     * Reject VLAN stacks exceeding the supported
     * maximum number of VLAN headers.
     */
    if (is_vlan(type))
        return 0;

    /*
     * ------------------------------------------------
     * Network-layer parsing
     * ------------------------------------------------
     *
     * Pass 0: outer network header.
     * Pass 1: inner GRE network header.
     *
     * Only one GRE decapsulation is performed.
     */
#pragma clang loop unroll(disable)
    for (int pass = 0; pass < 2; pass++) {

        fragmented = 0;

        /*
         * --------------------------------------------
         * IPv4
         * --------------------------------------------
         */
        if (type == ETH_P_IP) {

            if (remaining < 20 || !HAS(p, 20))
                return 0;

            /*
             * Validate IP version.
             */
            if ((p[0] >> 4) != 4)
                return 0;

            /*
             * IPv4 header length and total length.
             */
            hlen = (p[0] & 15) * 4;
            len = read16(p + 2);

            if (hlen < 20 ||
                len < hlen ||
                len > remaining ||
                !HAS(p, len))
                return 0;

            /*
             * Protocol and fragmentation state.
             */
            next = p[9];

            fragmented =
                (read16(p + 6) & 0x3fff) != 0;

            /*
             * Extract IPv4 addresses.
             */
            out->address_family = 4;

            __builtin_memcpy(
                out->src_addr,
                p + 12,
                4);

            __builtin_memcpy(
                out->dst_addr,
                p + 16,
                4);

            out->valid =
                PACKET_VALID_ADDR |
                PACKET_VALID_PROTO;

            out->pkt_len = len;

            /*
             * Advance to the IPv4 payload.
             */
            p += hlen;
            remaining = len - hlen;

        /*
         * --------------------------------------------
         * IPv6
         * --------------------------------------------
         */
        } else if (type == ETH_P_IPV6) {

            if (remaining < 40 || !HAS(p, 40))
                return 0;

            /*
             * Validate IP version.
             */
            if ((p[0] >> 4) != 6)
                return 0;

            /*
             * IPv6 payload length.
             */
            len = read16(p + 4);

            if (len > remaining - 40 ||
                !HAS(p, 40 + len))
                return 0;

            /*
             * Initial next-header protocol.
             */
            next = p[6];

            out->address_family = 6;
            out->valid = PACKET_VALID_PROTO;

            /*
             * Standalone IPv6:
             *   Extract protocol and outer VLAN only.
             *
             * GRE-encapsulated IPv6:
             *   Also extract inner IP addresses.
             */
            if (inner) {

                __builtin_memcpy(
                    out->src_addr,
                    p + 8,
                    16);

                __builtin_memcpy(
                    out->dst_addr,
                    p + 24,
                    16);

                out->valid |= PACKET_VALID_ADDR;
            }

            /*
             * Saturate packet length to the maximum
             * representable 16-bit value.
             */
            out->pkt_len =
                len > 65495 ? 65535 : len + 40;

            /*
             * Advance beyond the IPv6 base header.
             */
            p += 40;
            remaining = len;

            /*
             * ----------------------------------------
             * IPv6 extension-header traversal
             * ----------------------------------------
             *
             * Stage 3.1 uses bpf_loop() to isolate
             * extension-header verification.
             */
            if (is_ext(next)) {

                struct ipv6_walk_context walk = {
                    .xdp_ctx = xdp_ctx,
                    .data = data,
                    .data_end = data_end,

                    .offset =
                        (__u32)(p - (__u8 *)data),

                    .remaining = remaining,
                    .next = next,
                    .fragmented = fragmented,
                    .failed = 0,
                };

#ifdef __BPF__

                /*
                 * Kernel-side bounded callback.
                 */
                long iterations = bpf_loop(
                    MAX_IPV6_EXT_HEADERS,
                    ipv6_walk_step,
                    &walk,
                    0);

                if (iterations < 0)
                    return 0;

#else

                /*
                 * Host-side equivalent.
                 */
                for (__u32 i = 0;
                     i < MAX_IPV6_EXT_HEADERS;
                     i++) {

                    if (ipv6_walk_step(i, &walk))
                        break;
                }

#endif

                /*
                 * Reject malformed or unresolved
                 * extension-header chains.
                 */
                if (walk.failed ||
                    is_ext(walk.next))
                    return 0;

                /*
                 * Explicitly constrain the scalar
                 * offset before reconstructing
                 * the packet pointer.
                 */
                __u64 offset = walk.offset;

                /*
                * Constrain the callback's returned offset
                * to a verifier-friendly scalar range.
                */
                if (offset > MAX_PACKET_PARSE_OFFSET)
                    return 0;

                #ifdef __BPF__
                __asm__ __volatile__("" : "+r"(offset));
                #endif

                offset &= MAX_PACKET_PARSE_OFFSET;

                /*
                * Reconstruct the packet pointer from
                * the original packet base.
                */
                p = (__u8 *)data + offset;

                if (p > end)
                    return 0;

                /*
                 * Resume normal packet parsing.
                 */
                remaining = walk.remaining;
                next = walk.next;
                fragmented = walk.fragmented;
            }

        /*
         * --------------------------------------------
         * ARP
         * --------------------------------------------
         */
        } else if (type == ETH_P_ARP) {

            /*
             * Ethernet/IPv4 ARP requires 28 bytes.
             */
            if (remaining < 28 || !HAS(p, 28))
                return 0;

            /*
             * Validate:
             *
             * Hardware type    = Ethernet
             * Protocol type    = IPv4
             * Hardware length  = 6
             * Protocol length  = 4
             */
            if (read16(p) != 1 ||
                read16(p + 2) != ETH_P_IP ||
                p[4] != 6 ||
                p[5] != 4)
                return 0;

            /*
             * ARP events preserve VLAN metadata.
             * IP addresses, protocol and transport
             * ports remain unavailable.
             */
            out->event_type =
                PACKET_EVENT_TYPE_ARP;

            out->pkt_len = 28;

            return 1;

        /*
         * --------------------------------------------
         * Other GRE-encapsulated protocols
         * --------------------------------------------
         */
        } else {

            /*
             * Unsupported standalone EtherTypes
             * are not collected.
             */
            if (!inner)
                return 0;

            /*
             * Preserve the numeric EtherType for
             * otherwise unsupported GRE payloads.
             */
            out->event_type =
                PACKET_EVENT_TYPE_OTHER;

            out->protocol = type;

            out->protocol_kind =
                PACKET_PROTOCOL_KIND_ETHERTYPE;

            out->valid = PACKET_VALID_PROTO;

            return 1;
        }

        /*
         * ------------------------------------------------
         * GRE detection
         * ------------------------------------------------
         *
         * Do not recursively decapsulate nested GRE.
         */
        if (next != IPPROTO_GRE || inner)
            break;

        /*
         * Fragmented outer packets cannot be
         * safely decapsulated without reassembly.
         */
        if (fragmented ||
            remaining < 4 ||
            !HAS(p, 4))
            return 0;

        /*
         * ------------------------------------------------
         * GRE header
         * ------------------------------------------------
         */
        __u32 flags = read16(p);

        /*
         * Reject GRE routing and nonzero versions.
         */
        if (flags & 0x4007)
            return 0;

        /*
         * Encapsulated protocol EtherType.
         */
        type = read16(p + 2);

        /*
         * Calculate the complete GRE header length.
         *
         * Base header: 4 bytes
         * Checksum:    4 optional bytes
         * Key:         4 optional bytes
         * Sequence:    4 optional bytes
         */
        hlen = 4
            + ((flags & 0x8000) >> 13)
            + ((flags & 0x2000) >> 11)
            + ((flags & 0x1000) >> 10);

        if (hlen > remaining || !HAS(p, hlen))
            return 0;

        /*
         * Advance to the GRE payload.
         */
        p += hlen;
        remaining -= hlen;

        inner = 1;

        /*
         * Clear outer IP metadata.
         *
         * Outer VLAN metadata is deliberately
         * preserved for the final event.
         */
        __builtin_memset(
            out->src_addr,
            0,
            16);

        __builtin_memset(
            out->dst_addr,
            0,
            16);

        out->valid = 0;
        out->address_family = 0;
        out->pkt_len = 0;

        /*
         * ------------------------------------------------
         * GRE Transparent Ethernet Bridging
         * ------------------------------------------------
         */
        if (type == ETH_P_TEB) {

            /*
             * Parse the inner Ethernet header.
             */
            if (remaining < 14 || !HAS(p, 14))
                return 0;

            type = read16(p + 12);

            p += 14;
            remaining -= 14;

            /*
             * Traverse inner VLAN headers without
             * overwriting the outer VLAN ID.
             */
#pragma clang loop unroll(disable)
            for (int i = 0;
                 i < MAX_VLAN_TAGS;
                 i++) {

                if (!is_vlan(type))
                    break;

                if (remaining < 4 || !HAS(p, 4))
                    return 0;

                type = read16(p + 2);

                p += 4;
                remaining -= 4;
            }

            if (is_vlan(type))
                return 0;
        }
    }

    /*
     * ------------------------------------------------
     * Final IP metadata
     * ------------------------------------------------
     */
    out->event_type =
        PACKET_EVENT_TYPE_IP;

    out->protocol_kind =
        PACKET_PROTOCOL_KIND_IPPROTO;

    out->protocol = next;
    out->fragmented = fragmented;

    /*
     * Skip transport extraction for fragmented
     * packets and standalone IPv6 packets.
     */
    if (fragmented ||
        !(out->valid & PACKET_VALID_ADDR))
        return 1;

    /*
     * ------------------------------------------------
     * TCP transport header
     * ------------------------------------------------
     */
    if (next == IPPROTO_TCP) {

        /*
         * Minimum TCP header size is 20 bytes.
         */
        if (remaining < 20 || !HAS(p, 20))
            return 1;

        /*
         * TCP data offset is expressed in
         * four-byte units.
         */
        hlen = (p[12] >> 4) * 4;

        if (hlen < 20 ||
            hlen > remaining ||
            !HAS(p, hlen))
            return 1;

        /*
         * Extract TCP source and destination ports.
         */
        out->tcp_src_port = read16(p);
        out->tcp_dst_port = read16(p + 2);

        out->valid |= PACKET_VALID_TCP;

    /*
     * ------------------------------------------------
     * UDP transport header
     * ------------------------------------------------
     */
    } else if (next == IPPROTO_UDP) {

        /*
         * UDP header size is eight bytes.
         */
        if (remaining < 8 || !HAS(p, 8))
            return 1;

        /*
         * Validate UDP datagram length.
         */
        len = read16(p + 4);

        if (len < 8 || len > remaining)
            return 1;

        /*
         * Extract UDP source and destination ports.
         */
        out->udp_src_port = read16(p);
        out->udp_dst_port = read16(p + 2);

        out->valid |= PACKET_VALID_UDP;
    }

    return 1;
}

/*
 * ------------------------------------------------
 * Host-side compatibility wrapper
 * ------------------------------------------------
 *
 * Allows packet_parser_test.c to continue using
 * parse_packet() without an XDP context.
 */
#ifndef __BPF__

INLINE int parse_packet(
    void *data,
    void *data_end,
    struct parsed_packet *out)
{
    return parse_packet_ctx(
        (void *)0,
        data,
        data_end,
        out);
}

#endif

#undef HAS
#undef INLINE

#endif
