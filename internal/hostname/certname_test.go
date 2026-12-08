package hostname

import "testing"

// A Traefik with no certificate of its own serves a made-up one whose only
// name is "<hex>.<hex>.traefik.default"; that random name was listed as the
// host name of every such host.
func TestCertHostNameSkipsMadeUpCertificates(t *testing.T) {
	const ip = "host-a"
	for name, want := range map[string]bool{
		"bfaf77e6e652990d92147ad82ad9e8c1.e332af7ca2c5f26fb6bfd65e7b986ba5.traefik.default": false,
		"TRAEFIK DEFAULT CERT":                           false,
		"Kubernetes Ingress Controller Fake Certificate": false,
		"ingress.local":                                  false,
		"localhost":                                      false,
		"LOCALHOST.localdomain":                          false,
		"*.example.com":                                  false,
		"":                                               false,
		ip:                                               false,
		"nas.example.com":                                true,
		"traefik.example.com":                            true,
		"esxi-01":                                        true,
	} {
		if got := certHostName(name, ip); got != want {
			t.Errorf("certHostName(%q) = %v, want %v", name, got, want)
		}
	}
}
