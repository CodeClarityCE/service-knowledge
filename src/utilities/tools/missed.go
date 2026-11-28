package tools

import "fmt"

// MissedPackages collects the packages a batch import could not download.
type MissedPackages struct {
	Names []string
	first error
}

// Add records a package that was not downloaded and why.
func (m *MissedPackages) Add(name string, err error) {
	if m.first == nil {
		m.first = fmt.Errorf("%s: %w", name, err)
	}
	m.Names = append(m.Names, name)
}

func (m *MissedPackages) Error() string {
	return fmt.Sprintf("%d packages were not downloaded, the first: %v", len(m.Names), m.first)
}

func (m *MissedPackages) Unwrap() error { return m.first }

// Err returns the collected packages as an error, or nil when none were missed.
func (m *MissedPackages) Err() error {
	if len(m.Names) == 0 {
		return nil
	}
	return m
}
