//go:build !dev

package install

// DevBuild says whether this is the development build (signature_dev.go). This
// is every other build: `make build`, `make release`, the container image and
// a plain `go build`, all of which check the release signature.
const DevBuild = false
