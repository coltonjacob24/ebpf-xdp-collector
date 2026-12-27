package telemetry

// Mode identifies the diagnostic reporting destination.
type Mode string

const (
	ModeFile    Mode = "file"
	ModeDiscard Mode = "discard"
)

// Valid reports whether the telemetry mode is supported.
func (m Mode) Valid() bool {
	switch m {
	case ModeFile, ModeDiscard:
		return true
	default:
		return false
	}
}
