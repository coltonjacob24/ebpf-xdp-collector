#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>

#include "../xdp_collector.h"

int main(void)
{
    struct packet_event event;
    memset(&event, 0, sizeof(event));

    event.timestamp_ns = 1234567890123456789ULL;
    inet_pton(AF_INET, "192.168.1.10", event.src_addr);
    inet_pton(AF_INET, "10.0.0.25", event.dst_addr);
    event.tcp_src_port = 54321;
    event.tcp_dst_port = 443;
    event.protocol = 6;
    event.protocol_kind = PACKET_PROTOCOL_KIND_IPPROTO;
    event.address_family = 4;
    event.event_type = PACKET_EVENT_TYPE_IP;
    event.pkt_len = 1500;
    event.ifindex = 4242;
    event.vlan_id = 100;
    event.vlan_tag_count = 1;
    event.valid = PACKET_VALID_ADDR | PACKET_VALID_PROTO | PACKET_VALID_TCP;

    if (fwrite(&event, sizeof(event), 1, stdout) != 1) {
        perror("fwrite");
        return 1;
    }
    return 0;
}
