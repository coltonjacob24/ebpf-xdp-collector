package logging

import "testing"

func TestParseLevel(t *testing.T) {
	tests := []struct {
		input string
		want  Level
		valid bool
	}{
		{"debug", DEBUG, true},
		{"INFO", INFO, true},
		{" Warn ", WARN, true},
		{"invalid", "", false},
		{"", "", false},
		{"error", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			got, err := ParseLevel(tc.input)

			if (err == nil) != tc.valid {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLevelAllows(t *testing.T) {
	tests := []struct {
		minimum Level
		event   Level
		want    bool
	}{
		{DEBUG, DEBUG, true},
		{DEBUG, INFO, true},
		{DEBUG, WARN, true},

		{INFO, DEBUG, false},
		{INFO, INFO, true},
		{INFO, WARN, true},

		{WARN, DEBUG, false},
		{WARN, INFO, false},
		{WARN, WARN, true},

		{"INVALID", INFO, false},
		{INFO, "INVALID", false},
	}

	for _, tc := range tests {
		if got := tc.minimum.Allows(tc.event); got != tc.want {
			t.Errorf(
				"%s.Allows(%s) = %t, want %t",
				tc.minimum,
				tc.event,
				got,
				tc.want,
			)
		}
	}
}
