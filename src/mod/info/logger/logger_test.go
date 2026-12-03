package logger

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestToSingleLine(t *testing.T) {
	cases := map[string]string{
		"plain":          "plain",
		"a\nb":           `a\nb`,
		"a\r\nb":         `a\r\nb`,
		"line1\nline2\r": `line1\nline2\r`,
		"":               "",
	}
	for in, want := range cases {
		if got := toSingleLine(in); got != want {
			t.Errorf("toSingleLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLogMultilineMessage(t *testing.T) {
	l, err := NewLogger("zr", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l.Log("internal", "first line\nsecond line", nil, false)
	l.Log("internal", "first line\r\nsecond line", errors.New("error line 1\nerror line 2"), false)
	l.Close()

	raw, err := os.ReadFile(l.CurrentLogFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 log lines, got %d: %q", len(lines), raw)
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "[") || strings.Contains(line, "\r") {
			t.Errorf("unexpected log line: %q", line)
		}
	}
}
