package scanner

import (
	"sync"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/oui"
)

// openStackDB holds the prefix the default custom OUI table gives OpenStack.
func openStackDB() *oui.OUIDatabase {
	return &oui.OUIDatabase{Vendors: map[string]string{"FA:16:3E": "OpenStack/KVM (Neutron)"}}
}

// vendorBeforeOUIScanner is a scanner whose scan has not loaded the OUI
// database yet. It looks names up as sshScanner does, so the lookup an SSH
// sighting starts ends before the test.
func vendorBeforeOUIScanner(t *testing.T) *Scanner {
	t.Helper()
	s, _ := sshScanner(t, nil, nil)
	s.ouiPtr.Store(nil)
	return s
}

func hostVendor(t *testing.T, s *Scanner, ip string) string {
	t.Helper()
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	for _, h := range s.state.Hosts {
		if h.IP == ip {
			return h.Vendor
		}
	}
	t.Fatalf("%s is not listed", ip)
	return ""
}

// An SSH sighting that comes while the scan is still loading the OUI
// database lists the host Unknown. Loading it fills the vendor in, so two
// hosts of one prefix do not show different vendors.
func TestVendorFilledOnceOUILoads(t *testing.T) {
	s := vendorBeforeOUIScanner(t)
	s.ObserveSSH("t1", []models.SSHObservation{{IP: "192.0.2.41", MAC: "fa:16:3e:bd:55:88"}})
	if v := hostVendor(t, s, "192.0.2.41"); v != "Unknown" {
		t.Fatalf("before the database is loaded the vendor is %q, want Unknown", v)
	}

	s.ouiPtr.Store(openStackDB())
	s.fillUnknownVendors(s.dataGen)
	s.ObserveSSH("t1", []models.SSHObservation{{IP: "192.0.2.42", MAC: "fa:16:3e:78:43:a1"}})

	for _, ip := range []string{"192.0.2.41", "192.0.2.42"} {
		if v := hostVendor(t, s, ip); v != "OpenStack/KVM (Neutron)" {
			t.Errorf("%s vendor %q, want OpenStack/KVM (Neutron)", ip, v)
		}
	}
	s.state.Mu.RLock()
	for _, sg := range s.ssh.seen["t1"] {
		for mac, x := range sg.macs {
			if x.vendor != "OpenStack/KVM (Neutron)" {
				t.Errorf("sighting of %s keeps vendor %q", mac, x.vendor)
			}
		}
	}
	s.state.Mu.RUnlock()
}

// A host listed Unknown gets the vendor when a target reports its MAC again
// and the vendor is known by then, as when the sighting was taken in after
// the database was loaded but looked up before.
func TestVendorFilledWhenSeenAgain(t *testing.T) {
	s := vendorBeforeOUIScanner(t)
	s.ObserveSSH("t1", []models.SSHObservation{{IP: "192.0.2.41", MAC: "fa:16:3e:bd:55:88"}})
	s.ouiPtr.Store(openStackDB())
	s.ObserveSSH("t1", []models.SSHObservation{{IP: "192.0.2.41", MAC: "fa:16:3e:bd:55:88"}})
	if v := hostVendor(t, s, "192.0.2.41"); v != "OpenStack/KVM (Neutron)" {
		t.Errorf("vendor %q after the second sighting, want OpenStack/KVM (Neutron)", v)
	}
}

// A scan that replaced the one that loaded the database leaves the lists of
// the new one alone.
func TestFillUnknownVendorsOldGeneration(t *testing.T) {
	s := vendorBeforeOUIScanner(t)
	s.ObserveSSH("t1", []models.SSHObservation{{IP: "192.0.2.41", MAC: "fa:16:3e:bd:55:88"}})
	s.ouiPtr.Store(openStackDB())
	s.fillUnknownVendors(s.dataGen + 1)
	if v := hostVendor(t, s, "192.0.2.41"); v != "Unknown" {
		t.Errorf("vendor %q after a fill of another generation, want Unknown", v)
	}
}

// An SSH sighting looked up before the database was loaded, and taken in
// only after the scan stored it and filled in the Unknown vendors, gets the
// vendor too. The test holds state.Mu so the fill reads the lists first.
func TestVendorFilledForSightingInFlight(t *testing.T) {
	s := vendorBeforeOUIScanner(t)
	s.state.Mu.Lock()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.ObserveSSH("t1", []models.SSHObservation{{IP: "192.0.2.41", MAC: "fa:16:3e:bd:55:88"}})
	}()
	time.Sleep(50 * time.Millisecond)
	s.ouiPtr.Store(openStackDB())
	go func() { defer wg.Done(); s.fillUnknownVendors(s.dataGen) }()
	time.Sleep(50 * time.Millisecond)
	s.state.Mu.Unlock()
	wg.Wait()

	if v := hostVendor(t, s, "192.0.2.41"); v != "OpenStack/KVM (Neutron)" {
		t.Errorf("vendor %q, want OpenStack/KVM (Neutron)", v)
	}
	s.state.Mu.RLock()
	for _, sg := range s.ssh.seen["t1"] {
		for mac, x := range sg.macs {
			if x.vendor != "OpenStack/KVM (Neutron)" {
				t.Errorf("sighting of %s keeps vendor %q", mac, x.vendor)
			}
		}
	}
	s.state.Mu.RUnlock()
}
