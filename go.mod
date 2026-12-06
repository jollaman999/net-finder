module net-finder

go 1.27.0

toolchain go1.27.4

// The config folder docker-compose.yaml mounts holds root-only folders
// (tls, logs) once the container has run; ./... would stop on them.
ignore ./config

require (
	github.com/google/gopacket v1.1.19
	golang.org/x/net v0.63.0
	golang.org/x/sys v0.50.0
)
