package keystore

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func serializationTestFile() *File {
	return &File{
		Format:  FormatName,
		Version: FileFormatVersion,
		ID:      bytes.Repeat([]byte{0x11}, IDSize),
		KDF: KDFParams{
			Algorithm:   KDFAlgorithm,
			MemoryKiB:   KDFMemoryKiB,
			Iterations:  KDFIterations,
			Parallelism: KDFParallelism,
			Salt:        bytes.Repeat([]byte{0x22}, SaltSize),
		},
		Cipher: CipherParams{
			Algorithm: CipherAlgorithm,
			Nonce:     bytes.Repeat([]byte{0x33}, NonceSize),
		},
		Key: KeyParams{
			Algorithm:     KeyAlgorithm,
			Purpose:       PurposeTransaction,
			PublicKey:     bytes.Repeat([]byte{0x44}, PublicKeySize),
			EncryptedSeed: bytes.Repeat([]byte{0x55}, CiphertextSize),
		},
	}
}

func assertSerializationFilesEqual(t *testing.T, got, want *File) {
	t.Helper()

	if got == nil || want == nil {
		t.Fatal("unexpected nil File")
	}

	if got.Format != want.Format ||
		got.Version != want.Version ||
		got.KDF.Algorithm != want.KDF.Algorithm ||
		got.KDF.MemoryKiB != want.KDF.MemoryKiB ||
		got.KDF.Iterations != want.KDF.Iterations ||
		got.KDF.Parallelism != want.KDF.Parallelism ||
		got.Cipher.Algorithm != want.Cipher.Algorithm ||
		got.Key.Algorithm != want.Key.Algorithm ||
		got.Key.Purpose != want.Key.Purpose {
		t.Fatal("File metadata differs")
	}

	if !bytes.Equal(got.ID, want.ID) ||
		!bytes.Equal(got.KDF.Salt, want.KDF.Salt) ||
		!bytes.Equal(got.Cipher.Nonce, want.Cipher.Nonce) ||
		!bytes.Equal(got.Key.PublicKey, want.Key.PublicKey) ||
		!bytes.Equal(got.Key.EncryptedSeed, want.Key.EncryptedSeed) {
		t.Fatal("File byte fields differ")
	}
}

func TestMarshalParseRoundTrip(t *testing.T) {
	purposes := []Purpose{
		PurposeTransaction,
		PurposeContract,
		PurposeConsensus,
		PurposeKeyRotation,
	}

	for _, purpose := range purposes {
		t.Run(string(purpose), func(t *testing.T) {
			file := serializationTestFile()
			file.Key.Purpose = purpose

			encoded, err := Marshal(file)
			if err != nil {
				t.Fatalf("Marshal failed: %v", err)
			}

			if len(encoded) > MaxFileSize {
				t.Fatalf("encoded size = %d, exceeds %d", len(encoded), MaxFileSize)
			}

			parsed, err := Parse(encoded)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}

			assertSerializationFilesEqual(t, parsed, file)

			reencoded, err := Marshal(parsed)
			if err != nil {
				t.Fatalf("second Marshal failed: %v", err)
			}

			if !bytes.Equal(encoded, reencoded) {
				t.Fatal("Marshal(Parse(Marshal(file))) is not byte-identical")
			}
		})
	}
}

func TestMarshalCanonicalFieldOrderAndEncoding(t *testing.T) {
	file := serializationTestFile()

	got, err := Marshal(file)
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	want := fmt.Sprintf(
		`{"format":"%s","version":%d,"id":"%s","kdf":{"algorithm":"%s","memory_kib":%d,"iterations":%d,"parallelism":%d,"salt":"%s"},"cipher":{"algorithm":"%s","nonce":"%s"},"key":{"algorithm":"%s","purpose":"%s","public_key":"%s","encrypted_seed":"%s"}}`,
		FormatName,
		FileFormatVersion,
		base64.StdEncoding.EncodeToString(file.ID),
		KDFAlgorithm,
		KDFMemoryKiB,
		KDFIterations,
		KDFParallelism,
		base64.StdEncoding.EncodeToString(file.KDF.Salt),
		CipherAlgorithm,
		base64.StdEncoding.EncodeToString(file.Cipher.Nonce),
		KeyAlgorithm,
		PurposeTransaction,
		base64.StdEncoding.EncodeToString(file.Key.PublicKey),
		base64.StdEncoding.EncodeToString(file.Key.EncryptedSeed),
	)

	if string(got) != want {
		t.Fatal("Marshal output differs from canonical JSON representation")
	}
}

func TestMarshalRejectsInvalidFile(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*File)
		target error
	}{
		{
			name:   "nil file",
			mutate: nil,
			target: ErrInvalidFormat,
		},
		{
			name: "invalid format",
			mutate: func(f *File) {
				f.Format = "other"
			},
			target: ErrInvalidFormat,
		},
		{
			name: "unsupported version",
			mutate: func(f *File) {
				f.Version = 2
			},
			target: ErrUnsupportedVersion,
		},
		{
			name: "invalid purpose",
			mutate: func(f *File) {
				f.Key.Purpose = "unknown"
			},
			target: ErrInvalidPurpose,
		},
		{
			name: "invalid KDF",
			mutate: func(f *File) {
				f.KDF.MemoryKiB++
			},
			target: ErrInvalidKDFParams,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var file *File
			if tt.mutate != nil {
				file = serializationTestFile()
				tt.mutate(file)
			}

			encoded, err := Marshal(file)
			if encoded != nil {
				t.Fatal("Marshal returned bytes for invalid File")
			}
			if !errors.Is(err, tt.target) {
				t.Fatalf("error = %v, want %v", err, tt.target)
			}
		})
	}
}

func TestParseRejectsOversizedInput(t *testing.T) {
	data := bytes.Repeat([]byte{' '}, MaxFileSize+1)

	file, err := Parse(data)
	if file != nil {
		t.Fatal("Parse returned File for oversized input")
	}
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("error = %v, want ErrFileTooLarge", err)
	}
}

func TestParseRejectsMalformedJSON(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{name: "empty", data: ""},
		{name: "whitespace only", data: "   \n\t"},
		{name: "truncated", data: `{"format":`},
		{name: "top-level array", data: `[]`},
		{name: "top-level string", data: `"keystore"`},
		{name: "top-level null", data: `null`},
		{name: "trailing JSON value", data: `{} {}`},
		{name: "trailing garbage", data: `{} trailing`},
		{name: "invalid UTF-8", data: string([]byte{'"', 0xff, '"'})},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := Parse([]byte(tt.data))
			if file != nil {
				t.Fatal("Parse returned File for malformed JSON")
			}
			if !errors.Is(err, ErrInvalidFormat) {
				t.Fatalf("error = %v, want ErrInvalidFormat", err)
			}
		})
	}
}

func TestParseRejectsDuplicateMembers(t *testing.T) {
	valid, err := Marshal(serializationTestFile())
	if err != nil {
		t.Fatal(err)
	}

	data := strings.Replace(
		string(valid),
		`{"format":`,
		`{"format":"pqchain-keystore","format":`,
		1,
	)

	file, err := Parse([]byte(data))
	if file != nil {
		t.Fatal("Parse returned File containing duplicate members")
	}
	if !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("error = %v, want ErrInvalidFormat", err)
	}
}

func TestParseRejectsNestedDuplicateMembers(t *testing.T) {
	valid, err := Marshal(serializationTestFile())
	if err != nil {
		t.Fatal(err)
	}

	data := strings.Replace(
		string(valid),
		`"kdf":{"algorithm":`,
		`"kdf":{"algorithm":"argon2id","algorithm":`,
		1,
	)

	file, err := Parse([]byte(data))
	if file != nil {
		t.Fatal("Parse returned File containing nested duplicate members")
	}
	if !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("error = %v, want ErrInvalidFormat", err)
	}
}

func TestParseRejectsUnknownMembers(t *testing.T) {
	valid, err := Marshal(serializationTestFile())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		data string
	}{
		{
			name: "top-level",
			data: strings.Replace(
				string(valid),
				`{"format":`,
				`{"unexpected":true,"format":`,
				1,
			),
		},
		{
			name: "nested KDF",
			data: strings.Replace(
				string(valid),
				`"kdf":{"algorithm":`,
				`"kdf":{"unexpected":true,"algorithm":`,
				1,
			),
		},
		{
			name: "nested cipher",
			data: strings.Replace(
				string(valid),
				`"cipher":{"algorithm":`,
				`"cipher":{"unexpected":true,"algorithm":`,
				1,
			),
		},
		{
			name: "nested key",
			data: strings.Replace(
				string(valid),
				`"key":{"algorithm":`,
				`"key":{"unexpected":true,"algorithm":`,
				1,
			),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := Parse([]byte(tt.data))
			if file != nil {
				t.Fatal("Parse returned File containing unknown members")
			}
			if !errors.Is(err, ErrInvalidFormat) {
				t.Fatalf("error = %v, want ErrInvalidFormat", err)
			}
		})
	}
}

func TestParseRejectsWrongJSONTypes(t *testing.T) {
	valid, err := Marshal(serializationTestFile())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		data string
	}{
		{
			name: "version string",
			data: strings.Replace(
				string(valid),
				`"version":1`,
				`"version":"1"`,
				1,
			),
		},
		{
			name: "KDF memory string",
			data: strings.Replace(
				string(valid),
				`"memory_kib":65536`,
				`"memory_kib":"65536"`,
				1,
			),
		},
		{
			name: "ID number",
			data: strings.Replace(
				string(valid),
				`"id":"`+base64.StdEncoding.EncodeToString(serializationTestFile().ID)+`"`,
				`"id":123`,
				1,
			),
		},
		{
			name: "KDF object null",
			data: strings.Replace(
				string(valid),
				`"kdf":{`,
				`"kdf":null`,
				1,
			),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := Parse([]byte(tt.data))
			if file != nil {
				t.Fatal("Parse returned File for incorrect JSON type")
			}
			if !errors.Is(err, ErrInvalidFormat) {
				t.Fatalf("error = %v, want ErrInvalidFormat", err)
			}
		})
	}
}

func TestParseRejectsNonCanonicalBase64(t *testing.T) {
	valid, err := Marshal(serializationTestFile())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		data string
	}{
		{
			name: "invalid character",
			data: strings.Replace(
				string(valid),
				`"id":"`,
				`"id":"!`,
				1,
			),
		},
		{
			name: "URL-safe alphabet",
			data: strings.Replace(
				string(valid),
				base64.StdEncoding.EncodeToString(serializationTestFile().ID),
				"_____________________w==",
				1,
			),
		},
		{
			name: "embedded newline",
			data: strings.Replace(
				string(valid),
				base64.StdEncoding.EncodeToString(serializationTestFile().ID),
				base64.StdEncoding.EncodeToString(serializationTestFile().ID[:8])+"\n"+
					base64.StdEncoding.EncodeToString(serializationTestFile().ID[8:]),
				1,
			),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := Parse([]byte(tt.data))
			if file != nil {
				t.Fatal("Parse returned File for non-canonical Base64")
			}
			if !errors.Is(err, ErrInvalidFormat) {
				t.Fatalf("error = %v, want ErrInvalidFormat", err)
			}
		})
	}
}

func TestParseRejectsInvalidFileMetadata(t *testing.T) {
	valid, err := Marshal(serializationTestFile())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		data   string
		target error
	}{
		{
			name: "unsupported version",
			data: strings.Replace(
				string(valid),
				`"version":1`,
				`"version":2`,
				1,
			),
			target: ErrUnsupportedVersion,
		},
		{
			name: "unsupported purpose",
			data: strings.Replace(
				string(valid),
				`"purpose":"transaction"`,
				`"purpose":"unknown"`,
				1,
			),
			target: ErrInvalidPurpose,
		},
		{
			name: "invalid KDF parameters",
			data: strings.Replace(
				string(valid),
				`"memory_kib":65536`,
				`"memory_kib":65535`,
				1,
			),
			target: ErrInvalidKDFParams,
		},
		{
			name: "wrong public key size",
			data: strings.Replace(
				string(valid),
				base64.StdEncoding.EncodeToString(
					serializationTestFile().Key.PublicKey,
				),
				base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
				1,
			),
			target: ErrInvalidFormat,
		},
		{
			name: "wrong ciphertext size",
			data: strings.Replace(
				string(valid),
				base64.StdEncoding.EncodeToString(
					serializationTestFile().Key.EncryptedSeed,
				),
				base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
				1,
			),
			target: ErrInvalidCiphertext,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := Parse([]byte(tt.data))
			if file != nil {
				t.Fatal("Parse returned File for invalid metadata")
			}
			if !errors.Is(err, tt.target) {
				t.Fatalf("error = %v, want %v", err, tt.target)
			}
		})
	}
}

func TestMarshalDoesNotModifyInput(t *testing.T) {
	file := serializationTestFile()

	original := snapshotFile(file)

	if _, err := Marshal(file); err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}

	assertSerializationFilesEqual(t, file, original)
}

func TestParseDoesNotAliasInput(t *testing.T) {
	encoded, err := Marshal(serializationTestFile())
	if err != nil {
		t.Fatal(err)
	}

	original := bytes.Clone(encoded)

	file, err := Parse(encoded)
	if err != nil {
		t.Fatal(err)
	}

	for i := range encoded {
		encoded[i] = 0
	}

	if !bytes.Equal(encoded, bytes.Repeat([]byte{0}, len(encoded))) {
		t.Fatal("test input was not overwritten")
	}

	if file.Format != FormatName ||
		!bytes.Equal(file.ID, bytes.Repeat([]byte{0x11}, IDSize)) {
		t.Fatal("parsed File aliases the input buffer")
	}

	if !bytes.Equal(original[:1], []byte{'{'}) {
		t.Fatal("original test snapshot unexpectedly changed")
	}
}
