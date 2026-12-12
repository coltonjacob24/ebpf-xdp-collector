#define _GNU_SOURCE

#include <errno.h>
#include <inttypes.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/bpf.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "xdp_collector.h"
#include "packet_fixtures.h"

#define BPF_OBJECT_PATH "bpf/xdp_collector.o"
#define TEST_SAMPLE_RATE 16

/*
 * Mirror the statistics map ABI defined
 * in xdp_collector.c.
 */
struct xdp_stats {
    __u64 packets_seen;
    __u64 packets_parsed;
    __u64 ringbuf_reserve_failed;
    __u64 events_submitted;
    __u64 parse_failed;
    __u64 sampling_skipped;
    __u64 sample_counter;
};

_Static_assert(
    sizeof(struct xdp_stats) == 56,
    "Unexpected statistics ABI size");

_Static_assert(
    sizeof(struct packet_event) == 64,
    "Unexpected packet event ABI size");

struct event_capture {
    struct packet_event event;

    unsigned int received;
    unsigned int invalid_size;
};


struct expected_event {
    const char *src_addr;
    const char *dst_addr;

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
};

struct kernel_test_case {
    const char *name;

    void (*build)(struct frame *f);

    int expect_parsed;

    struct expected_event expected;
};

#define VALID_IP \
    (PACKET_VALID_ADDR | PACKET_VALID_PROTO)

#define VALID_TCP \
    (VALID_IP | PACKET_VALID_TCP)

#define VALID_UDP \
    (VALID_IP | PACKET_VALID_UDP)


static unsigned int failures = 0;

#define CHECK(condition, message)               \
    do {                                        \
        if (!(condition)) {                     \
            fprintf(stderr,                     \
                    "FAIL: %s\n", message);      \
            failures++;                         \
        } else {                                \
            printf("PASS: %s\n", message);       \
        }                                       \
    } while (0)

/*
 * Pin the test process to one permitted CPU.
 *
 * Sampling counters are per-CPU, so executing
 * all test packets on the same CPU ensures
 * deterministic sampling.
 */
static int pin_test_cpu(void)
{
    cpu_set_t allowed;
    cpu_set_t selected;

    CPU_ZERO(&allowed);

    if (sched_getaffinity(
            0, sizeof(allowed), &allowed) != 0) {
        perror("sched_getaffinity");
        return -1;
    }

    for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
        if (!CPU_ISSET(cpu, &allowed))
            continue;

        CPU_ZERO(&selected);
        CPU_SET(cpu, &selected);

        if (sched_setaffinity(
                0, sizeof(selected), &selected) != 0) {
            perror("sched_setaffinity");
            return -1;
        }

        printf("Test CPU: %d\n", cpu);

        return 0;
    }

    fprintf(stderr, "No permitted CPU found\n");

    return -1;
}

/*
 * Ring-buffer event callback.
 */
static int handle_event(
    void *ctx,
    void *data,
    size_t size)
{
    struct event_capture *capture = ctx;

    if (size != sizeof(struct packet_event)) {
        capture->invalid_size++;

        fprintf(
            stderr,
            "Unexpected ring-buffer event size: %zu\n",
            size);

        return 0;
    }

    memcpy(
        &capture->event,
        data,
        sizeof(capture->event));

    capture->received++;

    return 0;
}

/*
 * Read and aggregate all per-CPU statistics.
 */
static int read_stats(
    int map_fd,
    struct xdp_stats *total)
{
    int ncpus = libbpf_num_possible_cpus();

    if (ncpus <= 0) {
        fprintf(
            stderr,
            "Unable to determine possible CPU count\n");

        return -1;
    }

    struct xdp_stats *values = calloc(
        (size_t)ncpus,
        sizeof(*values));

    if (!values) {
        perror("calloc");
        return -1;
    }

    __u32 key = 0;

    if (bpf_map_lookup_elem(
            map_fd, &key, values) != 0) {
        perror("bpf_map_lookup_elem");

        free(values);
        return -1;
    }

    memset(total, 0, sizeof(*total));

    for (int i = 0; i < ncpus; i++) {
        total->packets_seen +=
            values[i].packets_seen;

        total->packets_parsed +=
            values[i].packets_parsed;

        total->ringbuf_reserve_failed +=
            values[i].ringbuf_reserve_failed;

        total->events_submitted +=
            values[i].events_submitted;

        total->parse_failed +=
            values[i].parse_failed;

        total->sampling_skipped +=
            values[i].sampling_skipped;

        total->sample_counter +=
            values[i].sample_counter;
    }

    free(values);

    return 0;
}

/*
 * Print aggregated statistics.
 */
static void print_stats(
    const struct xdp_stats *stats)
{
    printf("\nKernel statistics:\n");

    printf("  packets_seen:           %" PRIu64 "\n",
           (uint64_t)stats->packets_seen);

    printf("  packets_parsed:         %" PRIu64 "\n",
           (uint64_t)stats->packets_parsed);

    printf("  ringbuf_reserve_failed: %" PRIu64 "\n",
           (uint64_t)stats->ringbuf_reserve_failed);

    printf("  events_submitted:       %" PRIu64 "\n",
           (uint64_t)stats->events_submitted);

    printf("  parse_failed:           %" PRIu64 "\n",
           (uint64_t)stats->parse_failed);

    printf("  sampling_skipped:       %" PRIu64 "\n",
           (uint64_t)stats->sampling_skipped);

    printf("  sample_counter:         %" PRIu64 "\n",
           (uint64_t)stats->sample_counter);
}

/*
 * Execute one packet against the loaded
 * XDP program.
 */
static int run_packet(
    int prog_fd,
    const struct frame *f)
{
    unsigned char output[FIXTURE_CAPACITY] = {0};

    struct bpf_test_run_opts opts = {
        .sz = sizeof(opts),

        .data_in = f->data,
        .data_size_in = (__u32)f->len,

        .data_out = output,
        .data_size_out = sizeof(output),

        .repeat = 1,
    };

    int err = bpf_prog_test_run_opts(
        prog_fd,
        &opts);

    if (err != 0) {
        fprintf(
            stderr,
            "bpf_prog_test_run_opts failed: %d (%s)\n",
            err,
            strerror(err < 0 ? -err : err));

        return -1;
    }

    if (opts.retval != XDP_PASS) {
        fprintf(
            stderr,
            "Unexpected XDP action: %u\n",
            opts.retval);

        return -1;
    }

    if (opts.data_size_out != f->len ||
        memcmp(output, f->data, f->len) != 0) {
        fprintf(
            stderr,
            "XDP program modified the test packet\n");

        return -1;
    }

    return 0;
}

/*
 * Display the actual ring-buffer metadata.
 */
static void print_event(
    const struct packet_event *event)
{
    char src[INET6_ADDRSTRLEN] = "na";
    char dst[INET6_ADDRSTRLEN] = "na";

    if (event->valid & PACKET_VALID_ADDR) {
        int family =
            event->address_family == 4
                ? AF_INET
                : AF_INET6;

        inet_ntop(
            family,
            event->src_addr,
            src,
            sizeof(src));

        inet_ntop(
            family,
            event->dst_addr,
            dst,
            sizeof(dst));
    }

    printf("\nCaptured kernel event:\n");

    printf("  timestamp_ns:   %" PRIu64 "\n",
           (uint64_t)event->timestamp_ns);

    printf("  src_addr:       %s\n", src);
    printf("  dst_addr:       %s\n", dst);

    printf("  tcp_src_port:   %u\n",
           event->tcp_src_port);

    printf("  tcp_dst_port:   %u\n",
           event->tcp_dst_port);

    printf("  udp_src_port:   %u\n",
           event->udp_src_port);

    printf("  udp_dst_port:   %u\n",
           event->udp_dst_port);

    printf("  protocol:       %u\n",
           event->protocol);

    printf("  pkt_len:        %u\n",
           event->pkt_len);

    printf("  ifindex:        %u\n",
           event->ifindex);

    printf("  vlan_id:        %u\n",
           event->vlan_id);

    printf("  vlan_tag_count: %u\n",
           event->vlan_tag_count);

    printf("  address_family: %u\n",
           event->address_family);

    printf("  event_type:     %u\n",
           event->event_type);

    printf("  protocol_kind:  %u\n",
           event->protocol_kind);

    printf("  valid:          0x%02x\n",
           event->valid);

    printf("  reserved:       %u\n",
           event->reserved);
}


static void build_ipv4_tcp_fixture(struct frame *f)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f, 123, ETH_P_IP);

    f->len = off + add_ipv4(
        f->data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN);

    add_tcp(
        f->data + off + FIX_IPV4_LEN,
        54321,
        443);
}

static void build_ipv4_udp_fixture(struct frame *f)
{
    reset_frame(f);

    size_t off = add_eth(
        f->data, ETH_P_IP);

    f->len = off + add_ipv4(
        f->data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN);

    add_udp(
        f->data + off + FIX_IPV4_LEN,
        12345,
        53);
}

static void build_ipv4_icmp_fixture(struct frame *f)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f, 101, ETH_P_IP);

    f->len = off + add_ipv4(
        f->data + off,
        IPPROTO_ICMP,
        8);

    /* ICMP Echo Request. */
    f->data[off + FIX_IPV4_LEN] = 8;
}

static void build_arp_fixture(struct frame *f)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f, 200, ETH_P_ARP);

    f->len = off + add_arp(
        f->data + off,
        1);
}


static void build_ipv6_tcp_fixture(struct frame *f)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f, 300, ETH_P_IPV6);

    f->len = off + add_ipv6(
        f->data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN);

    add_tcp(
        f->data + off + FIX_IPV6_LEN,
        12345,
        443);
}

static void build_ipv6_extensions(
    struct frame *f,
    unsigned int count)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f, 301, ETH_P_IPV6);

    f->len = off + add_ipv6(
        f->data + off,
        IPPROTO_HOPOPTS,
        count * 8 + FIX_UDP_LEN);

    off += FIX_IPV6_LEN;

    for (unsigned int i = 0; i < count; i++) {
        uint8_t next =
            i + 1 == count
                ? IPPROTO_UDP
                : IPPROTO_DSTOPTS;

        off += add_ipv6_ext(
            f->data + off,
            next);
    }

    add_udp(
        f->data + off,
        12345,
        53);
}

static void build_ipv6_six_extensions(
    struct frame *f)
{
    build_ipv6_extensions(f, 6);
}

static void build_ipv6_seven_extensions(
    struct frame *f)
{
    build_ipv6_extensions(f, 7);
}


static void build_gre_ipv4_tcp_fixture(
    struct frame *f)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f, 400, ETH_P_IP);

    f->len = off + add_ipv4_addr(
        f->data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN +
        FIX_IPV4_LEN +
        FIX_TCP_LEN,
        "10.0.0.1",
        "10.0.0.2");

    off += FIX_IPV4_LEN;

    off += add_gre(
        f->data + off,
        0,
        ETH_P_IP);

    add_ipv4_addr(
        f->data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN,
        "192.0.2.100",
        "198.51.100.200");

    off += FIX_IPV4_LEN;

    add_tcp(
        f->data + off,
        54321,
        8443);
}

static void build_gre_ipv6_udp_fixture(
    struct frame *f)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f, 401, ETH_P_IP);

    f->len = off + add_ipv4(
        f->data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN +
        FIX_IPV6_LEN +
        FIX_UDP_LEN);

    off += FIX_IPV4_LEN;

    off += add_gre(
        f->data + off,
        0,
        ETH_P_IPV6);

    add_ipv6_addr(
        f->data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN,
        "2001:db8:1::100",
        "2001:db8:2::200");

    off += FIX_IPV6_LEN;

    add_udp(
        f->data + off,
        5353,
        53);
}

static void build_gre_outer_ipv6_fixture(
    struct frame *f)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f, 402, ETH_P_IPV6);

    f->len = off + add_ipv6(
        f->data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN +
        FIX_IPV4_LEN +
        FIX_UDP_LEN);

    off += FIX_IPV6_LEN;

    off += add_gre(
        f->data + off,
        0,
        ETH_P_IP);

    add_ipv4_addr(
        f->data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN,
        "192.0.2.50",
        "198.51.100.60");

    off += FIX_IPV4_LEN;

    add_udp(
        f->data + off,
        1234,
        53);
}

static void build_gre_arp_fixture(
    struct frame *f)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f, 403, ETH_P_IP);

    f->len = off + add_ipv4(
        f->data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN + FIX_ARP_LEN);

    off += FIX_IPV4_LEN;

    off += add_gre(
        f->data + off,
        0,
        ETH_P_ARP);

    add_arp(
        f->data + off,
        1);
}


static void build_gre_optional_fixture(
    struct frame *f)
{
    reset_frame(f);

    uint16_t flags =
        FIX_GRE_CHECKSUM |
        FIX_GRE_KEY |
        FIX_GRE_SEQUENCE;

    size_t gre_len = gre_header_len(flags);

    size_t off = add_vlan_eth(
        f, 404, ETH_P_IP);

    f->len = off + add_ipv4(
        f->data + off,
        IPPROTO_GRE,
        gre_len +
        FIX_IPV4_LEN +
        FIX_TCP_LEN);

    off += FIX_IPV4_LEN;

    off += add_gre(
        f->data + off,
        flags,
        ETH_P_IP);

    add_ipv4(
        f->data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN);

    off += FIX_IPV4_LEN;

    add_tcp(
        f->data + off,
        45678,
        443);
}

static void build_gre_vlan_fixture(
    struct frame *f)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f, 405, ETH_P_IP);

    f->len = off + add_ipv4(
        f->data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN +
        FIX_ETH_LEN +
        FIX_VLAN_LEN +
        FIX_IPV4_LEN +
        FIX_UDP_LEN);

    off += FIX_IPV4_LEN;

    off += add_gre(
        f->data + off,
        0,
        ETH_P_TEB);

    off += add_eth(
        f->data + off,
        ETH_P_8021Q);

    off += add_vlan(
        f->data + off,
        999,
        ETH_P_IP);

    add_ipv4(
        f->data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN);

    off += FIX_IPV4_LEN;

    add_udp(
        f->data + off,
        12345,
        53);
}


static void build_vlan_zero_fixture(
    struct frame *f)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f, 0, ETH_P_IP);

    f->len = off + add_ipv4(
        f->data + off,
        IPPROTO_UDP,
        FIX_UDP_LEN);

    add_udp(
        f->data + off + FIX_IPV4_LEN,
        1234,
        53);
}

static void build_tcp_zero_port_fixture(
    struct frame *f)
{
    reset_frame(f);

    size_t off = add_eth(
        f->data, ETH_P_IP);

    f->len = off + add_ipv4(
        f->data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN);

    add_tcp(
        f->data + off + FIX_IPV4_LEN,
        0,
        443);
}

static void build_ipv4_fragment_fixture(
    struct frame *f)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f, 500, ETH_P_IP);

    unsigned char *ip = f->data + off;

    f->len = off + add_ipv4(
        ip,
        IPPROTO_TCP,
        FIX_TCP_LEN + 4);

    /* More Fragments flag. */
    be16(ip + 6, 0x2000);

    add_tcp(
        ip + FIX_IPV4_LEN,
        12345,
        443);
}

static void build_malformed_tcp_fixture(
    struct frame *f)
{
    reset_frame(f);

    size_t off = add_eth(
        f->data, ETH_P_IP);

    f->len = off + add_ipv4(
        f->data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN);

    unsigned char *tcp =
        f->data + off + FIX_IPV4_LEN;

    add_tcp(tcp, 12345, 443);

    /* Invalid TCP data offset. */
    tcp[12] = 0x40;
}


static void build_truncated_gre_fixture(
    struct frame *f)
{
    reset_frame(f);

    size_t off = add_eth(
        f->data, ETH_P_IP);

    f->len = off + add_ipv4(
        f->data + off,
        IPPROTO_GRE,
        3);
}

static void build_unsupported_ethertype_fixture(
    struct frame *f)
{
    reset_frame(f);

    size_t off = add_eth(
        f->data,
        0x88B5);

    /*
     * Include a payload so that rejection
     * is based on the unsupported EtherType,
     * rather than an undersized frame.
     */
    memset(f->data + off, 0, 46);

    f->len = off + 46;
}


static void build_gre_ipv6_extensions_fixture(
    struct frame *f)
{
    reset_frame(f);

    const unsigned int count = 6;

    size_t off = add_vlan_eth(
        f, 600, ETH_P_IP);

    f->len = off + add_ipv4(
        f->data + off,
        IPPROTO_GRE,
        FIX_GRE_LEN +
        FIX_IPV6_LEN +
        count * 8 +
        FIX_UDP_LEN);

    off += FIX_IPV4_LEN;

    off += add_gre(
        f->data + off,
        0,
        ETH_P_IPV6);

    add_ipv6_addr(
        f->data + off,
        IPPROTO_HOPOPTS,
        count * 8 + FIX_UDP_LEN,
        "2001:db8:10::1",
        "2001:db8:20::2");

    off += FIX_IPV6_LEN;

    for (unsigned int i = 0; i < count; i++) {
        uint8_t next =
            i + 1 == count
                ? IPPROTO_UDP
                : IPPROTO_DSTOPTS;

        off += add_ipv6_ext(
            f->data + off,
            next);
    }

    add_udp(
        f->data + off,
        12345,
        53);
}


static const struct kernel_test_case test_cases[] = {
    {
        .name = "VLAN IPv4 TCP",
        .build = build_ipv4_tcp_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "192.0.2.10",
            .dst_addr = "198.51.100.20",
            .tcp_src_port = 54321,
            .tcp_dst_port = 443,
            .protocol = IPPROTO_TCP,
            .pkt_len = 40,
            .vlan_id = 123,
            .vlan_tag_count = 1,
            .address_family = 4,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_TCP,
        },
    },
    {
        .name = "IPv4 UDP",
        .build = build_ipv4_udp_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "192.0.2.10",
            .dst_addr = "198.51.100.20",
            .udp_src_port = 12345,
            .udp_dst_port = 53,
            .protocol = IPPROTO_UDP,
            .pkt_len = 28,
            .address_family = 4,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_UDP,
        },
    },
    {
        .name = "IPv4 ICMP",
        .build = build_ipv4_icmp_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "192.0.2.10",
            .dst_addr = "198.51.100.20",
            .protocol = IPPROTO_ICMP,
            .pkt_len = 28,
            .vlan_id = 101,
            .vlan_tag_count = 1,
            .address_family = 4,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_IP,
        },
    },
    {
        .name = "VLAN ARP",
        .build = build_arp_fixture,
        .expect_parsed = 1,
        .expected = {
            .pkt_len = 28,
            .vlan_id = 200,
            .vlan_tag_count = 1,
            .event_type = PACKET_EVENT_TYPE_ARP,
        },
    },
    {
        .name = "Standalone IPv6 TCP",
        .build = build_ipv6_tcp_fixture,
        .expect_parsed = 1,
        .expected = {
            .protocol = IPPROTO_TCP,
            .pkt_len = 60,
            .vlan_id = 300,
            .vlan_tag_count = 1,
            .address_family = 6,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = PACKET_VALID_PROTO,
        },
    },
    {
        .name = "IPv6 six extension headers",
        .build = build_ipv6_six_extensions,
        .expect_parsed = 1,
        .expected = {
            .protocol = IPPROTO_UDP,
            .pkt_len = 96,
            .vlan_id = 301,
            .vlan_tag_count = 1,
            .address_family = 6,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = PACKET_VALID_PROTO,
        },
    },
    {
        .name = "IPv6 seven extension headers",
        .build = build_ipv6_seven_extensions,
        .expect_parsed = 0,
    },
    {
        .name = "GRE inner IPv4 TCP",
        .build = build_gre_ipv4_tcp_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "192.0.2.100",
            .dst_addr = "198.51.100.200",
            .tcp_src_port = 54321,
            .tcp_dst_port = 8443,
            .protocol = IPPROTO_TCP,
            .pkt_len = 40,
            .vlan_id = 400,
            .vlan_tag_count = 1,
            .address_family = 4,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_TCP,
        },
    },
    {
        .name = "GRE inner IPv6 UDP",
        .build = build_gre_ipv6_udp_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "2001:db8:1::100",
            .dst_addr = "2001:db8:2::200",
            .udp_src_port = 5353,
            .udp_dst_port = 53,
            .protocol = IPPROTO_UDP,
            .pkt_len = 48,
            .vlan_id = 401,
            .vlan_tag_count = 1,
            .address_family = 6,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_UDP,
        },
    },
    {
        .name = "GRE over outer IPv6",
        .build = build_gre_outer_ipv6_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "192.0.2.50",
            .dst_addr = "198.51.100.60",
            .udp_src_port = 1234,
            .udp_dst_port = 53,
            .protocol = IPPROTO_UDP,
            .pkt_len = 28,
            .vlan_id = 402,
            .vlan_tag_count = 1,
            .address_family = 4,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_UDP,
        },
    },
    {
        .name = "GRE inner ARP",
        .build = build_gre_arp_fixture,
        .expect_parsed = 1,
        .expected = {
            .pkt_len = 28,
            .vlan_id = 403,
            .vlan_tag_count = 1,
            .event_type = PACKET_EVENT_TYPE_ARP,
        },
    },
    {
        .name = "GRE combined optional headers",
        .build = build_gre_optional_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "192.0.2.10",
            .dst_addr = "198.51.100.20",
            .tcp_src_port = 45678,
            .tcp_dst_port = 443,
            .protocol = IPPROTO_TCP,
            .pkt_len = 40,
            .vlan_id = 404,
            .vlan_tag_count = 1,
            .address_family = 4,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_TCP,
        },
    },
    {
        .name = "GRE outer and inner VLAN separation",
        .build = build_gre_vlan_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "192.0.2.10",
            .dst_addr = "198.51.100.20",
            .udp_src_port = 12345,
            .udp_dst_port = 53,
            .protocol = IPPROTO_UDP,
            .pkt_len = 28,
            .vlan_id = 405,
            .vlan_tag_count = 1,
            .address_family = 4,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_UDP,
        },
    },
    {
        .name = "VLAN ID zero",
        .build = build_vlan_zero_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "192.0.2.10",
            .dst_addr = "198.51.100.20",
            .udp_src_port = 1234,
            .udp_dst_port = 53,
            .protocol = IPPROTO_UDP,
            .pkt_len = 28,
            .vlan_id = 0,
            .vlan_tag_count = 1,
            .address_family = 4,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_UDP,
        },
    },
    {
        .name = "TCP source port zero",
        .build = build_tcp_zero_port_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "192.0.2.10",
            .dst_addr = "198.51.100.20",
            .tcp_src_port = 0,
            .tcp_dst_port = 443,
            .protocol = IPPROTO_TCP,
            .pkt_len = 40,
            .address_family = 4,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_TCP,
        },
    },
    {
        .name = "Fragmented IPv4",
        .build = build_ipv4_fragment_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "192.0.2.10",
            .dst_addr = "198.51.100.20",
            .protocol = IPPROTO_TCP,
            .pkt_len = 44,
            .vlan_id = 500,
            .vlan_tag_count = 1,
            .address_family = 4,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_IP,
        },
    },
    {
        .name = "Malformed TCP",
        .build = build_malformed_tcp_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "192.0.2.10",
            .dst_addr = "198.51.100.20",
            .protocol = IPPROTO_TCP,
            .pkt_len = 40,
            .address_family = 4,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_IP,
        },
    },
    {
        .name = "Truncated GRE",
        .build = build_truncated_gre_fixture,
        .expect_parsed = 0,
    },
    {
        .name = "Unsupported EtherType",
        .build = build_unsupported_ethertype_fixture,
        .expect_parsed = 0,
    },
    {
        .name = "GRE inner IPv6 six extension headers",
        .build = build_gre_ipv6_extensions_fixture,
        .expect_parsed = 1,
        .expected = {
            .src_addr = "2001:db8:10::1",
            .dst_addr = "2001:db8:20::2",
            .udp_src_port = 12345,
            .udp_dst_port = 53,
            .protocol = IPPROTO_UDP,
            .pkt_len = 96,
            .vlan_id = 600,
            .vlan_tag_count = 1,
            .address_family = 6,
            .event_type = PACKET_EVENT_TYPE_IP,
            .protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO,
            .valid = VALID_UDP,
        },
    },
};

#define KERNEL_TEST_COUNT \
    (sizeof(test_cases) / sizeof(test_cases[0]))

_Static_assert(
    KERNEL_TEST_COUNT == 20,
    "Unexpected kernel test count");


static int expected_address_matches(
    const unsigned char *actual,
    __u8 family,
    const char *expected)
{
    static const unsigned char zero[16] = {0};

    if (!expected)
        return memcmp(actual, zero, 16) == 0;

    if (family == 4)
        return address_equals(
            actual, AF_INET, expected);

    if (family == 6)
        return address_equals(
            actual, AF_INET6, expected);

    return 0;
}

static void validate_expected_event(
    const struct packet_event *actual,
    const struct expected_event *expected)
{
    CHECK(
        actual->timestamp_ns > 0,
        "Kernel timestamp populated");

    CHECK(
        expected_address_matches(
            actual->src_addr,
            expected->address_family,
            expected->src_addr),
        "Source address");

    CHECK(
        expected_address_matches(
            actual->dst_addr,
            expected->address_family,
            expected->dst_addr),
        "Destination address");

    CHECK(
        actual->tcp_src_port ==
            expected->tcp_src_port,
        "TCP source port");

    CHECK(
        actual->tcp_dst_port ==
            expected->tcp_dst_port,
        "TCP destination port");

    CHECK(
        actual->udp_src_port ==
            expected->udp_src_port,
        "UDP source port");

    CHECK(
        actual->udp_dst_port ==
            expected->udp_dst_port,
        "UDP destination port");

    CHECK(
        actual->protocol ==
            expected->protocol,
        "Protocol");

    CHECK(
        actual->pkt_len ==
            expected->pkt_len,
        "Packet length");

    CHECK(
        actual->vlan_id ==
            expected->vlan_id,
        "VLAN ID");

    CHECK(
        actual->vlan_tag_count ==
            expected->vlan_tag_count,
        "VLAN tag count");

    CHECK(
        actual->address_family ==
            expected->address_family,
        "Address family");

    CHECK(
        actual->event_type ==
            expected->event_type,
        "Event type");

    CHECK(
        actual->protocol_kind ==
            expected->protocol_kind,
        "Protocol kind");

    CHECK(
        actual->valid ==
            expected->valid,
        "Metadata validity flags");

    CHECK(
        actual->reserved == 0,
        "Reserved ABI byte");
}


static struct xdp_stats stats_difference(
    const struct xdp_stats *before,
    const struct xdp_stats *after)
{
    return (struct xdp_stats) {
        .packets_seen =
            after->packets_seen -
            before->packets_seen,

        .packets_parsed =
            after->packets_parsed -
            before->packets_parsed,

        .ringbuf_reserve_failed =
            after->ringbuf_reserve_failed -
            before->ringbuf_reserve_failed,

        .events_submitted =
            after->events_submitted -
            before->events_submitted,

        .parse_failed =
            after->parse_failed -
            before->parse_failed,

        .sampling_skipped =
            after->sampling_skipped -
            before->sampling_skipped,

        .sample_counter =
            after->sample_counter -
            before->sample_counter,
    };
}

static void validate_case_stats(
    const struct xdp_stats *stats,
    int expect_parsed)
{
    CHECK(
        stats->packets_seen ==
            TEST_SAMPLE_RATE,
        "All test packets observed");

    CHECK(
        stats->packets_parsed ==
            (expect_parsed ? TEST_SAMPLE_RATE : 0),
        "Expected parsed packet count");

    CHECK(
        stats->parse_failed ==
            (expect_parsed ? 0 : TEST_SAMPLE_RATE),
        "Expected parser failure count");

    CHECK(
        stats->ringbuf_reserve_failed == 0,
        "No ring-buffer reservation failures");

    CHECK(
        stats->events_submitted ==
            (expect_parsed ? 1 : 0),
        "Expected submitted event count");

    CHECK(
        stats->sampling_skipped ==
            (expect_parsed ? TEST_SAMPLE_RATE - 1 : 0),
        "Expected sampling skip count");

    CHECK(
        stats->sample_counter ==
            (expect_parsed ? TEST_SAMPLE_RATE : 0),
        "Expected sampling counter increase");

    CHECK(
        stats->packets_seen ==
            stats->packets_parsed +
            stats->parse_failed,
        "Parser accounting invariant");

    CHECK(
        stats->packets_parsed ==
            stats->sampling_skipped +
            stats->events_submitted +
            stats->ringbuf_reserve_failed,
        "Sampling accounting invariant");
}


static int run_kernel_test_case(
    int prog_fd,
    int stats_fd,
    struct ring_buffer *rb,
    struct event_capture *capture,
    const struct kernel_test_case *test,
    size_t index)
{
    struct frame fixture = {0};

    struct xdp_stats before = {0};
    struct xdp_stats after = {0};
    struct xdp_stats delta = {0};

    unsigned int initial_failures = failures;

    printf(
        "\n========================================\n");

    printf(
        "TEST %zu: %s\n",
        index + 1,
        test->name);

    printf(
        "========================================\n");

    /*
     * Ensure no previous case has left
     * unread events in the ring buffer.
     */
    memset(capture, 0, sizeof(*capture));

    int err = ring_buffer__poll(rb, 0);

    if (err < 0) {
        fprintf(
            stderr,
            "Initial ring-buffer drain failed: %d\n",
            err);

        return -1;
    }

    if (capture->received != 0 ||
        capture->invalid_size != 0) {
        fprintf(
            stderr,
            "Unexpected events from previous test\n");

        return -1;
    }

    memset(capture, 0, sizeof(*capture));

    test->build(&fixture);

    if (fixture.len < FIX_ETH_LEN ||
        fixture.len > sizeof(fixture.data)) {
        fprintf(
            stderr,
            "Invalid fixture length: %zu\n",
            fixture.len);

        return -1;
    }

    if (read_stats(stats_fd, &before) != 0)
        return -1;

    /*
     * Valid cases must begin on a sampling
     * boundary. Rejected packets do not
     * advance the sample counter.
     */
    if (before.sample_counter % TEST_SAMPLE_RATE != 0) {
        fprintf(
            stderr,
            "Unexpected sampling counter boundary\n");

        return -1;
    }

    printf(
        "Fixture size: %zu bytes\n",
        fixture.len);

    printf(
        "Expected parser outcome: %s\n",
        test->expect_parsed
            ? "accepted"
            : "rejected");

    for (unsigned int i = 0;
         i < TEST_SAMPLE_RATE;
         i++) {
        if (run_packet(prog_fd, &fixture) != 0)
            return -1;
    }

    CHECK(
        1,
        "All packets returned XDP_PASS unchanged");

    /*
     * Drain all available ring-buffer records.
     */
    do {
        err = ring_buffer__poll(rb, 0);

        if (err < 0) {
            fprintf(
                stderr,
                "Ring-buffer polling failed: %d\n",
                err);

            return -1;
        }
    } while (err > 0);

    CHECK(
        capture->invalid_size == 0,
        "No invalid event sizes");

    CHECK(
        capture->received ==
            (test->expect_parsed ? 1U : 0U),
        "Expected ring-buffer event count");

    if (test->expect_parsed &&
        capture->received == 1) {
        print_event(&capture->event);

        validate_expected_event(
            &capture->event,
            &test->expected);
    }

    if (read_stats(stats_fd, &after) != 0)
        return -1;

    delta = stats_difference(
        &before,
        &after);

    print_stats(&delta);

    validate_case_stats(
        &delta,
        test->expect_parsed);

    CHECK(
        delta.events_submitted ==
            capture->received,
        "Ring-buffer accounting invariant");

    if (failures != initial_failures) {
        fprintf(
            stderr,
            "\nFAILED TEST: %s\n",
            test->name);

        return 1;
    }

    printf(
        "\nPASSED TEST: %s\n",
        test->name);

    return 0;
}
 

int main(void)
{
    struct bpf_object *obj = NULL;
    struct ring_buffer *rb = NULL;

    struct event_capture capture = {0};
    struct xdp_stats total = {0};

    size_t passed = 0;
    size_t failed = 0;

    size_t expected_valid_cases = 0;
    size_t expected_rejected_cases = 0;

    uint64_t total_received = 0;

    int result = EXIT_FAILURE;

    printf("Kernel XDP regression suite\n");

    printf(
        "Packet event ABI: v%d (%zu bytes)\n",
        PACKET_EVENT_ABI_VERSION,
        sizeof(struct packet_event));

    printf(
        "Registered test cases: %zu\n",
        KERNEL_TEST_COUNT);

    if (pin_test_cpu() != 0)
        goto cleanup;

    /*
     * Load a fresh isolated BPF object.
     */
    obj = bpf_object__open_file(
        BPF_OBJECT_PATH,
        NULL);

    if (!obj) {
        fprintf(
            stderr,
            "Unable to open BPF object: %s\n",
            strerror(errno));

        goto cleanup;
    }

    long open_err = libbpf_get_error(obj);

    if (open_err) {
        fprintf(
            stderr,
            "BPF object open failed: %ld\n",
            open_err);

        obj = NULL;
        goto cleanup;
    }

    int err = bpf_object__load(obj);

    if (err != 0) {
        fprintf(
            stderr,
            "BPF object load failed: %d\n",
            err);

        goto cleanup;
    }

    printf("BPF object loaded successfully\n");

    struct bpf_program *prog =
        bpf_object__find_program_by_name(
            obj,
            "xdp_collector");

    if (!prog) {
        fprintf(
            stderr,
            "xdp_collector program not found\n");

        goto cleanup;
    }

    int prog_fd = bpf_program__fd(prog);

    int stats_fd =
        bpf_object__find_map_fd_by_name(
            obj,
            "stats");

    int events_fd =
        bpf_object__find_map_fd_by_name(
            obj,
            "events");

    if (prog_fd < 0 ||
        stats_fd < 0 ||
        events_fd < 0) {
        fprintf(
            stderr,
            "Unable to obtain required descriptors\n");

        goto cleanup;
    }

    printf("Program FD: %d\n", prog_fd);
    printf("Stats map FD: %d\n", stats_fd);
    printf("Events map FD: %d\n", events_fd);

    /*
     * Validate statistics map ABI.
     */
    struct bpf_map_info map_info = {0};
    __u32 info_len = sizeof(map_info);

    if (bpf_obj_get_info_by_fd(
            stats_fd,
            &map_info,
            &info_len) != 0) {
        perror("bpf_obj_get_info_by_fd");

        goto cleanup;
    }

    if (map_info.type != BPF_MAP_TYPE_PERCPU_ARRAY ||
        map_info.value_size != sizeof(struct xdp_stats) ||
        map_info.key_size != sizeof(__u32) ||
        map_info.max_entries != 1) {
        fprintf(
            stderr,
            "Unexpected statistics map ABI\n");

        goto cleanup;
    }

    /*
     * Establish the shared ring-buffer consumer.
     */
    rb = ring_buffer__new(
        events_fd,
        handle_event,
        &capture,
        NULL);

    if (!rb) {
        fprintf(
            stderr,
            "Unable to create ring-buffer consumer\n");

        goto cleanup;
    }

    /*
     * Calculate aggregate expectations
     * from the registered test cases.
     */
    for (size_t i = 0;
         i < KERNEL_TEST_COUNT;
         i++) {
        if (test_cases[i].expect_parsed)
            expected_valid_cases++;
        else
            expected_rejected_cases++;
    }

    /*
     * Execute every registered kernel test.
     */
    for (size_t i = 0;
         i < KERNEL_TEST_COUNT;
         i++) {
        int rc = run_kernel_test_case(
            prog_fd,
            stats_fd,
            rb,
            &capture,
            &test_cases[i],
            i);

        if (rc < 0) {
            fprintf(
                stderr,
                "\nInfrastructure failure in test %zu: %s\n",
                i + 1,
                test_cases[i].name);

            goto cleanup;
        }

        total_received += capture.received;

        if (rc == 0)
            passed++;
        else
            failed++;
    }

    /*
     * Validate aggregate statistics.
     */
    if (read_stats(stats_fd, &total) != 0)
        goto cleanup;

    printf(
        "\n========================================\n");

    printf("AGGREGATE KERNEL STATISTICS\n");

    printf(
        "========================================\n");

    print_stats(&total);

    CHECK(
        total.packets_seen ==
            KERNEL_TEST_COUNT * TEST_SAMPLE_RATE,
        "Aggregate observed packets");

    CHECK(
        total.packets_parsed ==
            expected_valid_cases * TEST_SAMPLE_RATE,
        "Aggregate parsed packets");

    CHECK(
        total.parse_failed ==
            expected_rejected_cases * TEST_SAMPLE_RATE,
        "Aggregate parser failures");

    CHECK(
        total.events_submitted ==
            expected_valid_cases,
        "Aggregate submitted events");

    CHECK(
        total_received ==
            expected_valid_cases,
        "Aggregate received events");

    CHECK(
        total.sampling_skipped ==
            expected_valid_cases *
            (TEST_SAMPLE_RATE - 1),
        "Aggregate sampling skips");

    CHECK(
        total.sample_counter ==
            expected_valid_cases * TEST_SAMPLE_RATE,
        "Aggregate sampling counter");

    CHECK(
        total.ringbuf_reserve_failed == 0,
        "Aggregate ring-buffer reservation failures");

    CHECK(
        total.packets_seen ==
            total.packets_parsed +
            total.parse_failed,
        "Aggregate parser accounting invariant");

    CHECK(
        total.packets_parsed ==
            total.sampling_skipped +
            total.events_submitted +
            total.ringbuf_reserve_failed,
        "Aggregate sampling accounting invariant");

    CHECK(
        total.events_submitted ==
            total_received,
        "Aggregate ring-buffer accounting invariant");

    /*
     * Print final suite summary.
     */
    printf(
        "\n========================================\n");

    printf("KERNEL REGRESSION SUMMARY\n");

    printf(
        "========================================\n");

    printf("Registered tests:  %zu\n",
           KERNEL_TEST_COUNT);

    printf("Passed tests:      %zu\n",
           passed);

    printf("Failed tests:      %zu\n",
           failed);

    printf("Failed assertions: %u\n",
           failures);

    printf("Accepted cases:    %zu\n",
           expected_valid_cases);

    printf("Rejected cases:    %zu\n",
           expected_rejected_cases);

    printf("Events received:   %" PRIu64 "\n",
           total_received);

    if (failed != 0 || failures != 0) {
        fprintf(
            stderr,
            "\nFAILED: Kernel XDP regression suite\n");

        goto cleanup;
    }

    printf(
        "\nPASS: %zu kernel regression scenarios; "
        "packet_event ABI v%d is %zu bytes.\n",
        KERNEL_TEST_COUNT,
        PACKET_EVENT_ABI_VERSION,
        sizeof(struct packet_event));

    result = EXIT_SUCCESS;

cleanup:
    if (rb)
        ring_buffer__free(rb);

    if (obj)
        bpf_object__close(obj);

    return result;
}