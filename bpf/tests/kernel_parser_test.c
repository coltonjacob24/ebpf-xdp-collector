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
 * Build a deterministic VLAN-tagged IPv4 TCP
 * packet using the shared fixture builders.
 */
static void build_ipv4_tcp_fixture(
    struct frame *f)
{
    reset_frame(f);

    size_t off = add_vlan_eth(
        f,
        123,
        ETH_P_IP);

    f->len = off + add_ipv4_addr(
        f->data + off,
        IPPROTO_TCP,
        FIX_TCP_LEN,
        "192.0.2.10",
        "198.51.100.20");

    add_tcp(
        f->data + off + FIX_IPV4_LEN,
        54321,
        443);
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

/*
 * Validate actual kernel-generated metadata.
 */
static void validate_ipv4_tcp_event(
    const struct packet_event *event)
{
    printf("\nEvent assertions:\n");

    CHECK(
        event->timestamp_ns > 0,
        "Kernel timestamp populated");

    CHECK(
        address_equals(
            event->src_addr,
            AF_INET,
            "192.0.2.10"),
        "Source IPv4 address");

    CHECK(
        address_equals(
            event->dst_addr,
            AF_INET,
            "198.51.100.20"),
        "Destination IPv4 address");

    CHECK(
        event->tcp_src_port == 54321,
        "TCP source port");

    CHECK(
        event->tcp_dst_port == 443,
        "TCP destination port");

    CHECK(
        event->udp_src_port == 0 &&
        event->udp_dst_port == 0,
        "UDP fields unset");

    CHECK(
        event->protocol == IPPROTO_TCP,
        "TCP protocol number");

    CHECK(
        event->pkt_len == 40,
        "IPv4 packet length");

    CHECK(
        event->vlan_id == 123,
        "VLAN ID");

    CHECK(
        event->vlan_tag_count == 1,
        "VLAN tag count");

    CHECK(
        event->address_family == 4,
        "IPv4 address family");

    CHECK(
        event->event_type ==
            PACKET_EVENT_TYPE_IP,
        "IP event type");

    CHECK(
        event->protocol_kind ==
            PACKET_PROTOCOL_KIND_IPPROTO,
        "IP protocol kind");

    CHECK(
        event->valid ==
            (PACKET_VALID_ADDR |
             PACKET_VALID_PROTO |
             PACKET_VALID_TCP),
        "Metadata validity flags");

    CHECK(
        event->reserved == 0,
        "Reserved ABI byte");
}

/*
 * Validate the per-CPU sampling and
 * statistics counters.
 */
static void validate_stats(
    const struct xdp_stats *stats)
{
    printf("\nStatistics assertions:\n");

    CHECK(
        stats->packets_seen == TEST_SAMPLE_RATE,
        "All test packets observed");

    CHECK(
        stats->packets_parsed == TEST_SAMPLE_RATE,
        "All test packets parsed");

    CHECK(
        stats->parse_failed == 0,
        "No parser failures");

    CHECK(
        stats->ringbuf_reserve_failed == 0,
        "No ring-buffer reservation failures");

    CHECK(
        stats->events_submitted == 1,
        "Exactly one event submitted");

    CHECK(
        stats->sampling_skipped ==
            TEST_SAMPLE_RATE - 1,
        "Exactly 15 packets skipped by sampling");

    CHECK(
        stats->sample_counter == TEST_SAMPLE_RATE,
        "Sampling counter correct");
}

int main(void)
{
    struct bpf_object *obj = NULL;
    struct ring_buffer *rb = NULL;

    struct event_capture capture = {0};
    struct xdp_stats stats = {0};
    struct frame fixture = {0};

    int result = EXIT_FAILURE;

    printf("Kernel XDP regression test\n");
    printf("Packet event ABI: v%d (%zu bytes)\n",
           PACKET_EVENT_ABI_VERSION,
           sizeof(struct packet_event));

    if (pin_test_cpu() != 0)
        goto cleanup;

    /*
     * Open a fresh BPF object.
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

    /*
     * Load the program and create fresh maps.
     * No network interface is attached.
     */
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
     * Validate statistics map ABI before
     * allocating the per-CPU lookup buffer.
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
     * Establish the ring-buffer consumer
     * before executing test packets.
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

    build_ipv4_tcp_fixture(&fixture);

    printf(
        "\nExecuting %d packets (%zu bytes each)\n",
        TEST_SAMPLE_RATE,
        fixture.len);

    for (unsigned int i = 0;
         i < TEST_SAMPLE_RATE;
         i++) {
        if (run_packet(prog_fd, &fixture) != 0)
            goto cleanup;
    }

    CHECK(
        1,
        "All packets returned XDP_PASS unchanged");

    /*
     * Consume events generated by the
     * completed synchronous test runs.
     */
    err = ring_buffer__poll(rb, 1000);

    if (err < 0) {
        fprintf(
            stderr,
            "Ring-buffer polling failed: %d\n",
            err);

        goto cleanup;
    }

    printf("\nRing-buffer assertions:\n");

    CHECK(
        capture.invalid_size == 0,
        "No invalid event sizes");

    CHECK(
        capture.received == 1,
        "Exactly one sampled event received");

    if (capture.received == 1) {
        print_event(&capture.event);

        validate_ipv4_tcp_event(
            &capture.event);
    }

    if (read_stats(stats_fd, &stats) != 0)
        goto cleanup;

    print_stats(&stats);
    validate_stats(&stats);

    if (failures != 0) {
        fprintf(
            stderr,
            "\nFAILED: %u kernel assertions\n",
            failures);

        goto cleanup;
    }

    printf(
        "\nPASS: Kernel IPv4 TCP regression test\n");

    result = EXIT_SUCCESS;

cleanup:
    if (rb)
        ring_buffer__free(rb);

    if (obj)
        bpf_object__close(obj);

    return result;
}
