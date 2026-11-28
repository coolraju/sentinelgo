package accesslog

import (
	"strings"
	"testing"
)

func TestCleanPathStripsQueryAndBoundsLength(t *testing.T) {
	if got := cleanPath("/reset?token=SECRET123"); got != "/reset" {
		t.Fatalf("query leaked: %q", got)
	}
	if got := cleanPath("/a#frag"); got != "/a" {
		t.Fatalf("fragment kept: %q", got)
	}
	if got := cleanPath("/" + strings.Repeat("x", 5000)); len(got) != 200 {
		t.Fatalf("len %d, want 200", len(got))
	}
}
