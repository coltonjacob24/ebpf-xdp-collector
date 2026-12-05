package processor

import "github.com/coltonjacob24/ebpf-xdp-collector/internal/influx"

type discardWriter struct{}

func (discardWriter) Write(event influx.PacketEvent) error {
	return nil
}

// NewDiscardWriter returns a writer that accepts and discards events.
func NewDiscardWriter() EventWriter {
	return discardWriter{}
}
