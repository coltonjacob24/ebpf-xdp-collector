package telemetry

import "testing"

func TestModeValid(t *testing.T) {
	tests := []struct {
		name string
		mode Mode
		want bool
	}{
		{
			name: "file",
			mode: ModeFile,
			want: true,
		},
		{
			name: "discard",
			mode: ModeDiscard,
			want: true,
		},
		{
			name: "empty",
			mode: Mode(""),
			want: false,
		},
		{
			name: "unsupported",
			mode: Mode("unsupported"),
			want: false,
		},
		{
			name: "uppercase",
			mode: Mode("FILE"),
			want: false,
		},
		{
			name: "whitespace",
			mode: Mode(" file "),
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.mode.Valid(); got != tt.want {
				t.Errorf(
					"Mode(%q).Valid() = %t; want %t",
					tt.mode,
					got,
					tt.want,
				)
			}
		})
	}
}

func TestModeValues(t *testing.T) {
	if string(ModeFile) != "file" {
		t.Errorf("unexpected file mode: %q", ModeFile)
	}

	if string(ModeDiscard) != "discard" {
		t.Errorf("unexpected discard mode: %q", ModeDiscard)
	}
}
