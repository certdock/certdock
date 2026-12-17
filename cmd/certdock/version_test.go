package main

import (
	"bytes"
	"testing"
)

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"version"}, &out); err != nil {
		t.Fatal(err)
	}
	if out.Len() == 0 || out.String() == "\n" {
		t.Fatalf("version printed %q", out.String())
	}

	old := version
	t.Cleanup(func() { version = old })
	version = "v1.2.3"
	out.Reset()
	if err := run([]string{"version"}, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "v1.2.3\n" {
		t.Errorf("version printed %q, want %q", got, "v1.2.3\n")
	}
}
