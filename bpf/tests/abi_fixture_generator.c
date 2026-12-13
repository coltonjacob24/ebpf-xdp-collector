#include <arpa/inet.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../xdp_collector.h"

#define FIXTURE_TIMESTAMP 1234567890123456789ULL

#define VALID_IP \
    (PACKET_VALID_ADDR | PACKET_VALID_PROTO)

#define VALID_TCP \
    (VALID_IP | PACKET_VALID_TCP)

#define VALID_UDP \
    (VALID_IP | PACKET_VALID_UDP)

/*
 * Compile-time verification of the complete ABI.
 */
_Static_assert(PACKET_EVENT_ABI_VERSION == 3,
               "Unexpected ABI version");

_Static_assert(sizeof(struct packet_event) == 64,
               "Unexpected event size");

#define CHECK_OFFSET(member, expected) \
    _Static_assert( \
        offsetof(struct packet_event, member) == expected, \
        "Unexpected offset: " #member)

CHECK_OFFSET(timestamp_ns, 0);
CHECK_OFFSET(src_addr, 8);
CHECK_OFFSET(dst_addr, 24);
CHECK_OFFSET(tcp_src_port, 40);
CHECK_OFFSET(tcp_dst_port, 42);
CHECK_OFFSET(udp_src_port, 44);
CHECK_OFFSET(udp_dst_port, 46);
CHECK_OFFSET(protocol, 48);
CHECK_OFFSET(pkt_len, 50);
CHECK_OFFSET(ifindex, 52);
CHECK_OFFSET(vlan_id, 56);
CHECK_OFFSET(vlan_tag_count, 58);
CHECK_OFFSET(address_family, 59);
CHECK_OFFSET(event_type, 60);
CHECK_OFFSET(protocol_kind, 61);
CHECK_OFFSET(valid, 62);
CHECK_OFFSET(reserved, 63);

#undef CHECK_OFFSET

static struct packet_event base_event(void)
{
    struct packet_event event;

    memset(&event, 0, sizeof(event));

    event.timestamp_ns = FIXTURE_TIMESTAMP;
    event.ifindex = 4242;

    return event;
}

static void set_addresses(
    struct packet_event *event,
    int family,
    const char *src,
    const char *dst)
{
    if (inet_pton(family, src, event->src_addr) != 1 ||
        inet_pton(family, dst, event->dst_addr) != 1) {
        fprintf(stderr, "Invalid fixture address\n");
        exit(EXIT_FAILURE);
    }

    event->address_family =
        family == AF_INET ? 4 : 6;

    event->valid |= PACKET_VALID_ADDR;
}

static struct packet_event ipv4_event(
    uint16_t protocol,
    uint16_t pkt_len)
{
    struct packet_event event = base_event();

    set_addresses(
        &event,
        AF_INET,
        "192.0.2.10",
        "198.51.100.20");

    event.protocol = protocol;
    event.pkt_len = pkt_len;
    event.event_type = PACKET_EVENT_TYPE_IP;
    event.protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO;
    event.valid |= PACKET_VALID_PROTO;

    return event;
}

static void set_vlan(
    struct packet_event *event,
    uint16_t vlan,
    uint8_t count)
{
    event->vlan_id = vlan;
    event->vlan_tag_count = count;
}

static void write_fixture(
    const char *directory,
    const char *name,
    const struct packet_event *event)
{
    char path[1024];

    int len = snprintf(
        path,
        sizeof(path),
        "%s/%s.bin",
        directory,
        name);

    if (len < 0 || (size_t)len >= sizeof(path)) {
        fprintf(stderr, "Fixture path too long\n");
        exit(EXIT_FAILURE);
    }

    FILE *file = fopen(path, "wb");

    if (!file) {
        perror(path);
        exit(EXIT_FAILURE);
    }

    if (fwrite(event, sizeof(*event), 1, file) != 1) {
        perror("fwrite");
        fclose(file);
        exit(EXIT_FAILURE);
    }

    if (fclose(file) != 0) {
        perror("fclose");
        exit(EXIT_FAILURE);
    }

    printf(
        "Generated %-36s %zu bytes\n",
        name,
        sizeof(*event));
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(
            stderr,
            "Usage: %s OUTPUT_DIRECTORY\n",
            argv[0]);

        return EXIT_FAILURE;
    }

    const char *directory = argv[1];

    struct packet_event event;

    /*
     * 1. VLAN IPv4 TCP
     */
    event = ipv4_event(6, 40);

    event.tcp_src_port = 54321;
    event.tcp_dst_port = 443;
    event.valid = VALID_TCP;

    set_vlan(&event, 123, 1);

    write_fixture(
        directory, "ipv4_tcp", &event);

    /*
     * 2. Untagged IPv4 UDP
     */
    event = ipv4_event(17, 28);

    event.udp_src_port = 12345;
    event.udp_dst_port = 53;
    event.valid = VALID_UDP;

    write_fixture(
        directory, "ipv4_udp", &event);

    /*
     * 3. IPv4 ICMP
     */
    event = ipv4_event(1, 28);

    set_vlan(&event, 101, 1);

    write_fixture(
        directory, "ipv4_icmp", &event);

    /*
     * 4. Standalone ARP
     */
    event = base_event();

    event.event_type = PACKET_EVENT_TYPE_ARP;
    event.pkt_len = 28;

    set_vlan(&event, 200, 1);

    write_fixture(
        directory, "arp", &event);

    /*
     * 5. Standalone IPv6
     */
    event = base_event();

    event.protocol = 6;
    event.pkt_len = 60;
    event.address_family = 6;
    event.event_type = PACKET_EVENT_TYPE_IP;
    event.protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO;
    event.valid = PACKET_VALID_PROTO;

    set_vlan(&event, 300, 1);

    write_fixture(
        directory, "ipv6_tcp", &event);

    /*
     * 6. GRE inner IPv4 TCP
     */
    event = ipv4_event(6, 40);

    set_addresses(
        &event,
        AF_INET,
        "192.0.2.100",
        "198.51.100.200");

    event.tcp_src_port = 54321;
    event.tcp_dst_port = 8443;
    event.valid = VALID_TCP;

    set_vlan(&event, 400, 1);

    write_fixture(
        directory, "gre_ipv4_tcp", &event);

    /*
     * 7. GRE inner IPv6 UDP
     */
    event = base_event();

    set_addresses(
        &event,
        AF_INET6,
        "2001:db8:10::1",
        "2001:db8:20::2");

    event.udp_src_port = 12345;
    event.udp_dst_port = 53;
    event.protocol = 17;
    event.pkt_len = 96;
    event.event_type = PACKET_EVENT_TYPE_IP;
    event.protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO;
    event.valid = VALID_UDP;

    set_vlan(&event, 600, 1);

    write_fixture(
        directory, "gre_ipv6_udp", &event);

    /*
     * 8. GRE unknown inner EtherType
     */
    event = base_event();

    event.protocol = 0x88B5;
    event.event_type = PACKET_EVENT_TYPE_OTHER;
    event.protocol_kind = PACKET_PROTOCOL_KIND_ETHERTYPE;
    event.valid = PACKET_VALID_PROTO;

    set_vlan(&event, 401, 1);

    write_fixture(
        directory, "gre_unknown_ethertype", &event);

    /*
     * 9. Valid VLAN ID zero
     */
    event = ipv4_event(17, 28);

    event.udp_src_port = 1234;
    event.udp_dst_port = 53;
    event.valid = VALID_UDP;

    set_vlan(&event, 0, 1);

    write_fixture(
        directory, "vlan_zero", &event);

    /*
     * 10. Valid TCP source port zero
     */
    event = ipv4_event(6, 40);

    event.tcp_src_port = 0;
    event.tcp_dst_port = 443;
    event.valid = VALID_TCP;

    write_fixture(
        directory, "tcp_port_zero", &event);

    /*
     * 11. Fragmented IPv4
     *
     * Transport metadata is unavailable.
     */
    event = ipv4_event(6, 44);

    set_vlan(&event, 500, 1);

    write_fixture(
        directory, "ipv4_fragment", &event);

    /*
     * 12. QinQ
     */
    event = ipv4_event(6, 40);

    event.tcp_src_port = 12345;
    event.tcp_dst_port = 443;
    event.valid = VALID_TCP;

    set_vlan(&event, 200, 2);

    write_fixture(
        directory, "qinq_tcp", &event);

    printf(
        "\nPASS: Generated 12 ABI v%d fixtures "
        "(%zu bytes each).\n",
        PACKET_EVENT_ABI_VERSION,
        sizeof(struct packet_event));

    return EXIT_SUCCESS;
}
