//go:build dev

package install

// DevBuild says whether this is the development build, built with -tags dev.
//
// It installs a release on its checksum alone and does not check the
// signature over SHA256SUMS, so the update path can be worked on without the
// release key. It is not a build to deploy: whoever can change one file of a
// release can change the checksums too. The process says so in its log as it
// starts and the Update tab says so beside the version.
const DevBuild = true
