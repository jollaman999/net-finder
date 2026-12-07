package install

import (
	"errors"
	"os"
)

// hasPrivilege says whether this process may write where an install writes:
// /usr/local/bin, the unit directory and root's config folder. The effective
// user is what the kernel checks those writes against.
func hasPrivilege() bool {
	return os.Geteuid() == 0
}

// CheckPrivilege reports whether this process may install at all. It is asked
// before anything is written.
func CheckPrivilege() error {
	if privileged() {
		return nil
	}

	return errors.New("installing the service needs root. Run it again through sudo, or as root")
}
