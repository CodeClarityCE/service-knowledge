package tools

import (
	"errors"
	"fmt"
)

// MissedPackages collects the packages a batch import could not download or store.
type MissedPackages struct {
	Names []string
	first error
}

// Add records a package that was not downloaded or stored and why.
func (m *MissedPackages) Add(name string, err error) {
	if m.first == nil {
		m.first = fmt.Errorf("%s: %w", name, err)
	}
	m.Names = append(m.Names, name)
}

func (m *MissedPackages) Error() string {
	return fmt.Sprintf("%d packages were not imported, the first: %v", len(m.Names), m.first)
}

func (m *MissedPackages) Unwrap() error { return m.first }

// Err returns the collected packages as an error, or nil when none were missed.
func (m *MissedPackages) Err() error {
	if len(m.Names) == 0 {
		return nil
	}
	return m
}

// ErrPackageNotFound marks a package the registry does not have.
var ErrPackageNotFound = errors.New("package not found")

// UnimportedPackages lists the packages an import could not store, split by why.
type UnimportedPackages struct {
	Language string
	Total    int
	// NotFound are packages the registry does not have, such as private ones.
	NotFound []string
	// Failed are packages that could not be fetched or stored.
	Failed []string
	first  error
}

// Add records a package that was not imported and why.
func (u *UnimportedPackages) Add(name string, err error) {
	if u.first == nil {
		u.first = fmt.Errorf("%s: %w", name, err)
	}
	if errors.Is(err, ErrPackageNotFound) {
		u.NotFound = append(u.NotFound, name)
	} else {
		u.Failed = append(u.Failed, name)
	}
}

func (u *UnimportedPackages) Error() string {
	return fmt.Sprintf("%d of %d %s packages were not imported, the first: %v", len(u.NotFound)+len(u.Failed), u.Total, u.Language, u.first)
}

func (u *UnimportedPackages) Unwrap() error { return u.first }

// Err returns the list as an error, or nil when every package was imported.
func (u *UnimportedPackages) Err() error {
	if len(u.NotFound)+len(u.Failed) == 0 {
		return nil
	}
	return u
}
