package keystore

import (
	"encoding/base64"
	"fmt"

	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
)

// jsonFile is the stable JSON representation of a PQChain keystore.
// Field declaration order defines the emitted member order.
type jsonFile struct {
	Format  string     `json:"format"`
	Version int        `json:"version"`
	ID      string     `json:"id"`
	KDF     jsonKDF    `json:"kdf"`
	Cipher  jsonCipher `json:"cipher"`
	Key     jsonKey    `json:"key"`
}

type jsonKDF struct {
	Algorithm   string `json:"algorithm"`
	MemoryKiB   uint32 `json:"memory_kib"`
	Iterations  uint32 `json:"iterations"`
	Parallelism uint8  `json:"parallelism"`
	Salt        string `json:"salt"`
}

type jsonCipher struct {
	Algorithm string `json:"algorithm"`
	Nonce     string `json:"nonce"`
}

type jsonKey struct {
	Algorithm     string  `json:"algorithm"`
	Purpose       Purpose `json:"purpose"`
	PublicKey     string  `json:"public_key"`
	EncryptedSeed string  `json:"encrypted_seed"`
}

// Marshal serializes a validated keystore into the canonical PQChain V1
// JSON representation.
//
// The output uses compact JSON, a fixed struct field order, and standard
// padded Base64 encoding. It performs no file system I/O.
func Marshal(file *File) ([]byte, error) {
	if err := file.Validate(); err != nil {
		return nil, err
	}

	// Work from an independent snapshot so the returned JSON does not
	// depend on subsequent caller mutations after this function returns.
	snapshot := snapshotFile(file)
	if err := snapshot.Validate(); err != nil {
		return nil, err
	}

	wire := jsonFile{
		Format:  snapshot.Format,
		Version: snapshot.Version,
		ID:      base64.StdEncoding.EncodeToString(snapshot.ID),
		KDF: jsonKDF{
			Algorithm:   snapshot.KDF.Algorithm,
			MemoryKiB:   snapshot.KDF.MemoryKiB,
			Iterations:  snapshot.KDF.Iterations,
			Parallelism: snapshot.KDF.Parallelism,
			Salt:        base64.StdEncoding.EncodeToString(snapshot.KDF.Salt),
		},
		Cipher: jsonCipher{
			Algorithm: snapshot.Cipher.Algorithm,
			Nonce:     base64.StdEncoding.EncodeToString(snapshot.Cipher.Nonce),
		},
		Key: jsonKey{
			Algorithm:     snapshot.Key.Algorithm,
			Purpose:       snapshot.Key.Purpose,
			PublicKey:     base64.StdEncoding.EncodeToString(snapshot.Key.PublicKey),
			EncryptedSeed: base64.StdEncoding.EncodeToString(snapshot.Key.EncryptedSeed),
		},
	}

	encoded, err := jsonv2.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("%w: JSON marshal: %v", ErrInvalidFormat, err)
	}
	if len(encoded) > MaxFileSize {
		return nil, ErrFileTooLarge
	}

	return encoded, nil
}

// Parse strictly parses a PQChain V1 JSON keystore.
//
// It rejects oversized input, duplicate object members, unknown members,
// invalid UTF-8, trailing JSON values, non-canonical Base64, and any
// structurally invalid keystore. It performs no file system I/O,
// key derivation, or decryption.
func Parse(data []byte) (*File, error) {
	if len(data) > MaxFileSize {
		return nil, ErrFileTooLarge
	}

	var wire jsonFile
	if err := jsonv2.Unmarshal(
		data,
		&wire,
		jsonv2.RejectUnknownMembers(true),
		jsontext.AllowDuplicateNames(false),
		jsontext.AllowInvalidUTF8(false),
	); err != nil {
		return nil, fmt.Errorf("%w: JSON parse: %v", ErrInvalidFormat, err)
	}

	id, err := decodeCanonicalBase64("id", wire.ID)
	if err != nil {
		return nil, err
	}

	salt, err := decodeCanonicalBase64("kdf.salt", wire.KDF.Salt)
	if err != nil {
		return nil, err
	}

	nonce, err := decodeCanonicalBase64("cipher.nonce", wire.Cipher.Nonce)
	if err != nil {
		return nil, err
	}

	publicKey, err := decodeCanonicalBase64("key.public_key", wire.Key.PublicKey)
	if err != nil {
		return nil, err
	}

	encryptedSeed, err := decodeCanonicalBase64(
		"key.encrypted_seed",
		wire.Key.EncryptedSeed,
	)
	if err != nil {
		return nil, err
	}

	file := &File{
		Format:  wire.Format,
		Version: wire.Version,
		ID:      id,
		KDF: KDFParams{
			Algorithm:   wire.KDF.Algorithm,
			MemoryKiB:   wire.KDF.MemoryKiB,
			Iterations:  wire.KDF.Iterations,
			Parallelism: wire.KDF.Parallelism,
			Salt:        salt,
		},
		Cipher: CipherParams{
			Algorithm: wire.Cipher.Algorithm,
			Nonce:     nonce,
		},
		Key: KeyParams{
			Algorithm:     wire.Key.Algorithm,
			Purpose:       wire.Key.Purpose,
			PublicKey:     publicKey,
			EncryptedSeed: encryptedSeed,
		},
	}

	if err := file.Validate(); err != nil {
		return nil, err
	}

	return file, nil
}

// decodeCanonicalBase64 accepts only canonical, padded standard Base64.
//
// Re-encoding the decoded bytes and comparing them with the original text
// rejects alternate representations, including embedded CR/LF characters.
func decodeCanonicalBase64(field, encoded string) ([]byte, error) {
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: invalid Base64 in %s",
			ErrInvalidFormat,
			field,
		)
	}

	if base64.StdEncoding.EncodeToString(decoded) != encoded {
		return nil, fmt.Errorf(
			"%w: non-canonical Base64 in %s",
			ErrInvalidFormat,
			field,
		)
	}

	return decoded, nil
}
