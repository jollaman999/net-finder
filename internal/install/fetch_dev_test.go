//go:build dev

package install

import (
	"context"
	"crypto/ed25519"
	"testing"
)

// The development build takes a release on its checksum alone, whatever its
// signature, and says so with Verified false.
func TestDevBuildTakesAReleaseWhateverItsSignature(t *testing.T) {
	for name, change := range map[string]func(map[string][]byte){
		"signed with another key": func(a map[string][]byte) {
			a[signatureAsset] = ed25519.Sign(otherSigningKey, a[sha256SumsAsset])
		},
		"not signed at all": func(a map[string][]byte) { delete(a, signatureAsset) },
	} {
		t.Run(name, func(t *testing.T) {
			assets := goodRelease(t, "v5.0.0")
			change(assets)
			latest, _ := countedRelease(t, "v5.0.0", assets)

			fetched, err := fetchFrom(context.Background(), t.TempDir(), testRunning, latest)
			if err != nil {
				t.Fatalf("fetch: %v", err)
			}
			defer fetched.Close()

			if fetched.Source != SourceRelease || fetched.Verified {
				t.Fatalf("fetched %+v, want the release, not verified", fetched)
			}
		})
	}
}
