package v1alpha1

import (
	"math/rand"
	"strings"
	"testing"
)

// TestProxyValidationInertUnderFuzz asserts that every value ValidateProxyURL
// accepts is structurally inert: it matches the allowed pattern AND contains
// none of the strvals/YAML metacharacters that drive the injection sinks. The
// validator may reject anything; what it must never do is accept a value that
// still carries a metacharacter. Pass threshold: 100% of accepted values inert.
func TestProxyValidationInertUnderFuzz(t *testing.T) {
	const iterations = 1000
	// Characters mixed into candidate URLs, weighted toward the dangerous ones.
	alphabet := []rune("abcABC0123./-_~%:@" + ",=[]\"{}' \r\n\t" + "https://")
	r := rand.New(rand.NewSource(1))

	accepted := 0
	for i := 0; i < iterations; i++ {
		n := 1 + r.Intn(40)
		var sb strings.Builder
		// Half the candidates start from a plausible URL prefix so some are accepted.
		if r.Intn(2) == 0 {
			sb.WriteString("https://host")
		}
		for j := 0; j < n; j++ {
			sb.WriteRune(alphabet[r.Intn(len(alphabet))])
		}
		candidate := sb.String()

		if err := ValidateProxyURL(candidate); err == nil {
			accepted++
			if !proxyURLRegexp.MatchString(candidate) {
				t.Fatalf("accepted value does not match pattern: %q", candidate)
			}
			if i := strings.IndexAny(candidate, proxyMetacharacters); i >= 0 {
				t.Fatalf("accepted value carries metacharacter %q: %q", candidate[i], candidate)
			}
		}
	}
	// Sanity: the corpus must exercise the accept path, or the test proves nothing.
	if accepted == 0 {
		t.Fatal("fuzz corpus accepted zero values; test exercises only the reject path")
	}
	t.Logf("accepted %d/%d candidates, all inert", accepted, iterations)
}
