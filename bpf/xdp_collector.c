#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "xdp_collector.h"
#include "packet_parser.h"

#define SAMPLE_RATE 16

struct xdp_stats {
    __u64 packets_seen;
    __u64 packets_parsed;
    __u64 ringbuf_reserve_failed;
    __u64 events_submitted;
    __u64 parse_failed;
    __u64 sampling_skipped;
    __u64 sample_counter;
};

/*
 * Per-CPU counters avoid cross-CPU contention.
 * There is one stats entry, at key 0, for each possible CPU.
 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xdp_stats);
} stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

SEC("xdp")
int xdp_collector(struct xdp_md *ctx)
{
    __u32 key = 0;
    struct xdp_stats *counter;

    counter = bpf_map_lookup_elem(&stats, &key);
    if (counter)
        counter->packets_seen++;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct parsed_packet packet = {};

    if (!parse_packet_ctx(
            ctx,
            data,
            data_end,
            &packet)) {

        if (counter)
            counter->parse_failed++;

        return XDP_PASS;
    }

    if (counter) 
        counter->packets_parsed++;
    
    if (counter) {
        counter->sample_counter++;

        if (counter->sample_counter % SAMPLE_RATE != 0) {
            counter->sampling_skipped++;
            return XDP_PASS;
        }
    }

    struct packet_event *e;

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

    if (!e) {
        if (counter)
            counter->ringbuf_reserve_failed++;
        return XDP_PASS;
    }

    e->timestamp_ns = bpf_ktime_get_ns();
    __builtin_memcpy(e->src_addr, packet.src_addr, sizeof(e->src_addr));
    __builtin_memcpy(e->dst_addr, packet.dst_addr, sizeof(e->dst_addr));
    e->tcp_src_port = packet.tcp_src_port;
    e->tcp_dst_port = packet.tcp_dst_port;
    e->udp_src_port = packet.udp_src_port;
    e->udp_dst_port = packet.udp_dst_port;
    e->protocol = packet.protocol;
    e->pkt_len = packet.pkt_len;
    e->ifindex = ctx->ingress_ifindex;
    e->vlan_id = packet.vlan_id;
    e->vlan_tag_count = packet.vlan_tag_count;
    e->address_family = packet.address_family;
    e->event_type = packet.event_type;
    e->protocol_kind = packet.protocol_kind;
    e->valid = packet.valid;
    e->reserved = 0;

    bpf_ringbuf_submit(e, 0);

    if (counter)
        counter->events_submitted++;

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
