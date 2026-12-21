package main

import "testing"

func TestMergevetGetenvPrefersPublicNameWithLegacyFallback(t *testing.T) {
	t.Setenv("MERGEVET_EXAMPLE_KNOB", "")
	t.Setenv("VERIFORGE_EXAMPLE_KNOB", "legacy")
	if got := mergevetGetenv("VERIFORGE_EXAMPLE_KNOB"); got != "legacy" {
		t.Fatalf("legacy fallback = %q, want legacy", got)
	}
	t.Setenv("MERGEVET_EXAMPLE_KNOB", "public")
	if got := mergevetGetenv("VERIFORGE_EXAMPLE_KNOB"); got != "public" {
		t.Fatalf("public name = %q, want public", got)
	}
	if got := mergevetGetenv("UNRELATED_KNOB"); got != "" {
		t.Fatalf("unrelated = %q, want empty", got)
	}
}
