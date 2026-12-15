package ebpf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

type Loader struct {
	objs         *xdpObjects
	links        []link.Link
	reader       *ringbuf.Reader
	readerClose  sync.Once
	closeErr     error
	linkClose    sync.Once
	linkCloseErr error
}

type XDPStats struct {
	PacketsSeen          uint64
	PacketsParsed        uint64
	RingbufReserveFailed uint64
	EventsSubmitted      uint64
	ParseFailed          uint64
	SamplingSkipped      uint64
	SampleCounter        uint64
}

func NewLoader(interfaces []string) (*Loader, error) {
	if len(interfaces) == 0 {
		return nil, errors.New("at least one interface is required")
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock limit: %w", err)
	}

	objs := &xdpObjects{}

	opts := &ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{
			LogLevel:     ebpf.LogLevelBranch | ebpf.LogLevelInstruction,
			LogSizeStart: 1 << 20,
		},
	}

	if err := loadXdpObjects(objs, opts); err != nil {
		var verifierErr *ebpf.VerifierError
		if errors.As(err, &verifierErr) {
			return nil, fmt.Errorf("load eBPF objects:\n%+v", verifierErr)
		}
		return nil, fmt.Errorf("load eBPF objects: %w", err)
	}

	reader, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		_ = objs.Close()
		return nil, fmt.Errorf("create ring buffer reader: %w", err)
	}

	attachedLinks := make([]link.Link, 0, len(interfaces))
	seen := make(map[string]bool)

	cleanup := func() {
		_ = reader.Close()
		for _, attached := range attachedLinks {
			_ = attached.Close()
		}
		_ = objs.Close()
	}

	for _, iface := range interfaces {
		if seen[iface] {
			cleanup()
			return nil, fmt.Errorf("interface %q was specified more than once", iface)
		}
		seen[iface] = true

		networkInterface, err := net.InterfaceByName(iface)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("find interface %s: %w", iface, err)
		}

		attached, err := link.AttachXDP(link.XDPOptions{
			Program:   objs.XdpCollector,
			Interface: networkInterface.Index,
			Flags:     link.XDPDriverMode,
		})
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("attach XDP to %s: %w", iface, err)
		}

		attachedLinks = append(attachedLinks, attached)
	}

	return &Loader{
		objs:   objs,
		links:  attachedLinks,
		reader: reader,
	}, nil
}

func (l *Loader) Start(
	ctx context.Context,
	handler func([]byte),
) error {
	watchDone := make(chan struct{})
	watchExited := make(chan struct{})

	var shutdownErr error

	go func() {
		defer close(watchExited)

		select {
		case <-ctx.Done():
			// Stop producing events before draining.
			if err := l.detachLinks(); err != nil {
				shutdownErr = fmt.Errorf(
					"detach XDP during shutdown: %w",
					err,
				)

				l.closeReader()
				return
			}

			// Wake the reader and consume pending events.
			if err := l.reader.Flush(); err != nil {
				shutdownErr = fmt.Errorf(
					"flush ring buffer: %w",
					err,
				)

				l.closeReader()
				return
			}

		case <-watchDone:
		}
	}()

	var record ringbuf.Record
	var readErr error

	for {
		err := l.reader.ReadInto(&record)

		if err != nil {
			switch {
			case errors.Is(err, ringbuf.ErrFlushed):
				// Pending samples have been consumed.

			case errors.Is(err, ringbuf.ErrClosed):
				// Reader was explicitly closed.

			default:
				readErr = fmt.Errorf(
					"read from ring buffer: %w",
					err,
				)
			}

			break
		}

		handler(record.RawSample)
	}

	// Wait for the shutdown watcher before returning.
	close(watchDone)
	<-watchExited

	return errors.Join(readErr, shutdownErr)
}

func (l *Loader) Stats() (XDPStats, error) {
	var result XDPStats

	if l == nil || l.objs == nil || l.objs.Stats == nil {
		return result, errors.New("XDP stats map is unavailable")
	}

	possibleCPUs, err := ebpf.PossibleCPU()
	if err != nil {
		return result, fmt.Errorf(
			"get possible CPU count: %w", err,
		)
	}

	values := make([]xdpXdpStats, possibleCPUs)

	key := uint32(0)

	if err := l.objs.Stats.Lookup(&key, &values); err != nil {
		return result, fmt.Errorf(
			"read XDP stats map: %w", err,
		)
	}

	for _, value := range values {
		result.PacketsSeen += value.PacketsSeen
		result.PacketsParsed += value.PacketsParsed
		result.RingbufReserveFailed += value.RingbufReserveFailed
		result.EventsSubmitted += value.EventsSubmitted
		result.ParseFailed += value.ParseFailed
		result.SamplingSkipped += value.SamplingSkipped
		result.SampleCounter += value.SampleCounter
	}

	return result, nil
}

func (l *Loader) closeReader() {
	l.readerClose.Do(func() {
		l.closeErr = l.reader.Close()
	})
}

// detachLinks stops XDP event production while keeping
// the ring-buffer reader and eBPF maps open.
func (l *Loader) detachLinks() error {
	l.linkClose.Do(func() {
		var errs []error

		for i, attached := range l.links {
			if attached == nil {
				continue
			}

			if err := attached.Close(); err != nil {
				errs = append(errs, fmt.Errorf(
					"detach XDP link %d: %w",
					i,
					err,
				))
			}
		}

		l.linkCloseErr = errors.Join(errs...)
	})

	return l.linkCloseErr
}

// Stop stops userspace ring-buffer reading and detaches the XDP program.
// The eBPF maps remain open so final statistics can still be read.
// Stop detaches XDP and closes the ring-buffer reader.
// For graceful shutdown, cancel the Start context and
// wait for Start to return before calling Stop.
//
// The eBPF maps remain open so final statistics can
// still be read.
func (l *Loader) Stop() error {
	detachErr := l.detachLinks()

	l.closeReader()

	var readerErr error

	if l.closeErr != nil {
		readerErr = fmt.Errorf(
			"close ring buffer reader: %w",
			l.closeErr,
		)
	}

	return errors.Join(detachErr, readerErr)
}

// Close releases the eBPF maps and programs.
// Call Stop first if you need to read final statistics.
func (l *Loader) Close() error {
	stopErr := l.Stop()

	var objectErr error
	if l.objs != nil {
		objectErr = l.objs.Close()
	}

	if stopErr != nil && objectErr != nil {
		return fmt.Errorf("%v; close eBPF objects: %w", stopErr, objectErr)
	}
	if stopErr != nil {
		return stopErr
	}
	if objectErr != nil {
		return fmt.Errorf("close eBPF objects: %w", objectErr)
	}

	return nil
}
