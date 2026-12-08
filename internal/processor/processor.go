package processor

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"strings"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/influx"
	"golang.org/x/sys/unix"
)

const packetEventSize = 32

// rawPacket mirrors packet_event in bpf/xdp_collector.h.
type rawPacket struct {
	Timestamp    uint64
	SourceIP     uint32
	DestIP       uint32
	SourcePort   uint16
	DestPort     uint16
	Protocol     uint8
	PktLen       uint16
	IfIndex      uint32
	VLANID       uint16
	VLANTagCount uint8
}

type packetWriter interface {
	Write(event influx.PacketEvent) error
}

type EventWriter interface {
	Write(event influx.PacketEvent) error
}

type Processor struct {
	//writer            packetWriter
	writer            EventWriter
	interfaceName     func(uint32) string
	interfaceNames    sync.Map
	events            atomic.Uint64
	parseErrors       atomic.Uint64
	writeErrors       atomic.Uint64
	wallClockOffsetNS int64
	hasClockOffset    bool
}
type Stats struct {
	Events      uint64
	ParseErrors uint64
	WriteErrors uint64
}

/*
	func New(writer packetWriter) *Processor {
		p := &Processor{writer: writer}

		var ts unix.Timespec
		if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err == nil {
			monoNS := ts.Sec*int64(time.Second) + ts.Nsec
			p.wallClockOffsetNS = time.Now().UnixNano() - monoNS
			p.hasClockOffset = true
		}

		return p
	}
*/
func New(writer EventWriter) *Processor {
	p := &Processor{writer: writer}

	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err == nil {
		monoNS := ts.Sec*int64(time.Second) + ts.Nsec
		p.wallClockOffsetNS = time.Now().UnixNano() - monoNS
		p.hasClockOffset = true
	}

	return p
}

// Optimized to reduce overhead -> reducing OS lookups without
// changing packet contents
func (p *Processor) resolveInterfaceName(index uint32) string {
	if index == 0 {
		return "unknown"
	}

	if cached, ok := p.interfaceNames.Load(index); ok {
		return cached.(string)
	}

	iface, err := net.InterfaceByIndex(int(index))
	if err != nil {
		return fmt.Sprintf("ifindex-%d", index)
	}

	actual, _ := p.interfaceNames.LoadOrStore(index, iface.Name)
	return actual.(string)
}

// HandleEvent intentionally avoids per-packet logging; use Stats for counters.
func (p *Processor) HandleEvent(raw []byte) {
	p.events.Add(1)
	event, err := parseRawEvent(raw)
	if err != nil {
		p.parseErrors.Add(1)
		return
	}

	var packetTime time.Time

	if p.hasClockOffset {
		packetTime = time.Unix(
			0,
			int64(event.Timestamp)+p.wallClockOffsetNS,
		).UTC()
	} else {
		packetTime = time.Now().UTC()
	}

	resolver := p.interfaceName
	if resolver == nil {
		resolver = p.resolveInterfaceName
	}

	interfaceName := resolver(event.IfIndex)

	src_IP, dst_IP := "na", "na"
	
	protocol := strconv.ItoA(int(event.Protocol))
	tcp_src_port, tcp_dst_port := "na", "na"
	udp_src_port, udp_dst_port := "na", "na"

	if protocol == "6" || protocol == "17" {
		if protocol == "6" {
			tcp_src_port = strconv.ItoA(int(event.SourcePort))
			tcp_dst_port = strconv.ItoA(int(event.DestPort))
		} else {
			udp_src_port = strconv.ItoA(int(event.SourcePort))
			udp_dst_port = strconv.ItoA(int(event.DestPort))
		}

		src_IP, dst_IP = intToIP(event.SourceIP).String(), intToIP(event.DestIP).String()
		
	} else {
		if protocol != "" {
			src_IP, dst_IP = intToIP(event.SourceIP).String(), intToIP(event.DestIP).String()
		}
	}
		
	packet := influx.PacketEvent{
		Timestamp:    packetTime,
		SourceIP:     intToIP(event.SourceIP).String(),
		DestIP:       intToIP(event.DestIP).String(),
		TCPSourcePort:   tcp_src_port,
		TCPDestPort:     tcp_dst_port,
		UDPSourcePort:   udp_src_port,
		UDPDestPort:     udp_dst_port,
		Protocol:     protocol,
		VLANID:       strconv.ItoA(int(event.VLANID)),
	}
	
	if err := p.writer.Write(packet); err != nil {
		p.writeErrors.Add(1)
	}
}

func (p *Processor) Stats() Stats {
	return Stats{Events: p.events.Load(), ParseErrors: p.parseErrors.Load(), WriteErrors: p.writeErrors.Load()}
}

func parseRawEvent(data []byte) (*rawPacket, error) {
	if len(data) != packetEventSize {
		return nil, fmt.Errorf("invalid event size: got %d, want %d", len(data), packetEventSize)
	}
	return &rawPacket{
		Timestamp:    binary.LittleEndian.Uint64(data[0:8]),
		SourceIP:     binary.LittleEndian.Uint32(data[8:12]),
		DestIP:       binary.LittleEndian.Uint32(data[12:16]),
		SourcePort:   binary.LittleEndian.Uint16(data[16:18]),
		DestPort:     binary.LittleEndian.Uint16(data[18:20]),
		Protocol:     data[20],
		PktLen:       binary.LittleEndian.Uint16(data[22:24]),
		IfIndex:      binary.LittleEndian.Uint32(data[24:28]),
		VLANID:       binary.LittleEndian.Uint16(data[28:30]),
		VLANTagCount: data[30],
	}, nil
}

func intToIP(ip uint32) net.IP {
	result := make(net.IP, net.IPv4len)
	binary.LittleEndian.PutUint32(result, ip)
	return result
}
