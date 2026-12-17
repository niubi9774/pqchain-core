package account

import (
	"encoding/hex"
	"fmt"
	"time"
)

const (
	FormatName        = "pqchain-account"
	FileFormatVersion = 1
	IDSize            = 16
	MaxFileSize       = 4096
)

// KeyReferences contains references to Key Manager keys.
// Empty strings mean that no key is associated.
type KeyReferences struct {
	Transaction string `json:"transaction"`
	Contract    string `json:"contract"`
	KeyRotation string `json:"key_rotation"`
}

// Account contains public account metadata only.
// It never contains private key material or passphrases.
type Account struct {
	Format    string        `json:"format"`
	Version   int           `json:"version"`
	ID        string        `json:"id"`
	CreatedAt string        `json:"created_at"`
	Keys      KeyReferences `json:"keys"`
}

// Validate checks the account's canonical metadata.
func (a *Account) Validate() error {
	if a == nil {
		return fmt.Errorf("%w: nil account", ErrInvalidAccount)
	}

	if a.Format != FormatName {
		return fmt.Errorf("%w: invalid format", ErrInvalidAccount)
	}

	if a.Version != FileFormatVersion {
		return fmt.Errorf("%w: %w", ErrInvalidAccount, ErrUnsupportedVersion)
	}

	if err := validateID(a.ID); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidAccount, err)
	}

	if a.CreatedAt == "" {
		return fmt.Errorf("%w: missing creation time", ErrInvalidAccount)
	}

	t, err := time.Parse(time.RFC3339Nano, a.CreatedAt)
	if err != nil {
		return fmt.Errorf("%w: invalid creation time", ErrInvalidAccount)
	}

	if t.Location() != time.UTC || t.Format(time.RFC3339Nano) != a.CreatedAt {
		return fmt.Errorf("%w: non-canonical creation time", ErrInvalidAccount)
	}

	if err := validateKeyReferences(&a.Keys); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidAccount, err)
	}

	return nil
}

// validateKeyReferences validates the key associations of an account.
//
// An empty reference means that no key is associated. A non-empty reference
// must be a canonical lowercase hexadecimal key ID, and no two references may
// point at the same key.
func validateKeyReferences(refs *KeyReferences) error {
	if refs == nil {
		return nil
	}

	entries := []struct {
		name string
		ref  string
	}{
		{"transaction", refs.Transaction},
		{"contract", refs.Contract},
		{"key_rotation", refs.KeyRotation},
	}

	seen := make(map[string]string, len(entries))

	for _, entry := range entries {
		if entry.ref == "" {
			continue
		}

		if err := validateID(entry.ref); err != nil {
			return fmt.Errorf("%w: invalid %s key reference", err, entry.name)
		}

		if previous, ok := seen[entry.ref]; ok {
			return fmt.Errorf(
				"duplicate key reference: the %s and %s references use the same key",
				previous,
				entry.name,
			)
		}

		seen[entry.ref] = entry.name
	}

	return nil
}

func validateID(id string) error {
	if len(id) != IDSize*2 {
		return ErrInvalidID
	}

	decoded, err := hex.DecodeString(id)
	if err != nil {
		return ErrInvalidID
	}

	if hex.EncodeToString(decoded) != id {
		return ErrInvalidID
	}

	return nil
}

// Clone returns an independent account value.
func (a *Account) Clone() *Account {
	if a == nil {
		return nil
	}

	clone := *a
	return &clone
}
