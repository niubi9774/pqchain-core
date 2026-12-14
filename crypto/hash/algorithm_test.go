package hash_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/pqchain/pqchain/crypto/hash"
)

// The known answers of the SHA3-384 algorithm of the registry.
//
// Every value was computed with the hashlib module of Python and with
// OpenSSL, independently of this package. The two implementations agreed
// on every value.
const (
	katSHA3_384ABC             = "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"
	katSHA3_384BlockHash       = "574108253e6d9e963249c14dff09e0ccdd3621d3f5ec0c7e5f89200a59729d00e8e4322bb5216a8cfe9a9b60ff97ceea"
	katSHA3_384SMTEmptyZero    = "817d8c9fbcaa1201950a7184b2b704a1df67a16c5662dd902577703e1f6bf48483e6493b92a9b54c910526be15b6ff81"
	katSHA3_384SMTEmptyMax     = "8bec03ee683da34efcfecb3b6415f9f2981a027cd5950c19edf22eecfcd26eac01358651547931f91be110cd1e367d18"
	katSHA3_384SMTLeafKeyValue = "fc4d98fff9cd139408bfea4c521d889652f81fffca6612f7b098609329f52d772a6e0bc6189114fb7e7c603e5c739932"
	katSHA3_384SMTNodeDepth    = "b693acbe527884c2885084af575ce46ad6058e180375a613a0603d4047327392ef282fe34db35c80ef6cbf10fb59b5e5"
	katSHA3_384ZerosTwoBlocks  = "d594703d816a1aeb814436c53ec54d7100c5edfb4f806a253fbf6b052864d1000b5a1a66a066b5d680bfae9ac3e5bcf6"
)

// algorithmHex returns the hexadecimal encoding of a digest.
func algorithmHex(sum []byte) string {
	return hex.EncodeToString(sum)
}

// algorithmUint64 returns the big endian encoding of an unsigned integer.
func algorithmUint64(value uint64) []byte {
	encoded := make([]byte, 8)
	binary.BigEndian.PutUint64(encoded, value)

	return encoded
}

// The registry holds the parameters of the SHA3-256 algorithm.
func TestAlgorithmSHA3_256Params(t *testing.T) {
	params, err := hash.AlgSHA3_256.Params()
	if err != nil {
		t.Fatalf("Params() error = %v", err)
	}

	if params.ID != hash.AlgSHA3_256 {
		t.Fatalf("ID = 0x%02x, want 0x%02x", uint8(params.ID), uint8(hash.AlgSHA3_256))
	}

	if params.Name != "SHA3-256" {
		t.Fatalf("Name = %q, want %q", params.Name, "SHA3-256")
	}

	if params.OutputSize != 32 {
		t.Fatalf("OutputSize = %d, want 32", params.OutputSize)
	}

	if params.Rate != 136 {
		t.Fatalf("Rate = %d, want 136", params.Rate)
	}

	if params.BlockSize != 136 {
		t.Fatalf("BlockSize = %d, want 136", params.BlockSize)
	}

	if !params.Legacy {
		t.Fatal("Legacy = false, want true")
	}
}

// The registry holds the parameters of the SHA3-384 algorithm.
func TestAlgorithmSHA3_384Params(t *testing.T) {
	params, err := hash.AlgSHA3_384.Params()
	if err != nil {
		t.Fatalf("Params() error = %v", err)
	}

	if params.ID != hash.AlgSHA3_384 {
		t.Fatalf("ID = 0x%02x, want 0x%02x", uint8(params.ID), uint8(hash.AlgSHA3_384))
	}

	if params.Name != "SHA3-384" {
		t.Fatalf("Name = %q, want %q", params.Name, "SHA3-384")
	}

	if params.OutputSize != 48 {
		t.Fatalf("OutputSize = %d, want 48", params.OutputSize)
	}

	if params.Rate != 104 {
		t.Fatalf("Rate = %d, want 104", params.Rate)
	}

	if params.BlockSize != 104 {
		t.Fatalf("BlockSize = %d, want 104", params.BlockSize)
	}

	if params.Legacy {
		t.Fatal("Legacy = true, want false")
	}
}

// The digest of an algorithm has the output size of the algorithm.
func TestAlgorithmOutputSizes(t *testing.T) {
	testCases := []struct {
		algorithm hash.Algorithm
		want      int
	}{
		{hash.AlgSHA3_256, 32},
		{hash.AlgSHA3_384, 48},
	}

	for _, testCase := range testCases {
		t.Run(testCase.algorithm.String(), func(t *testing.T) {
			digest, err := testCase.algorithm.NewDigest()
			if err != nil {
				t.Fatalf("NewDigest() error = %v", err)
			}

			if got := digest.Size(); got != testCase.want {
				t.Fatalf("Size() = %d, want %d", got, testCase.want)
			}

			digest.Write([]byte("abc"))

			sum := digest.Sum(nil)

			if len(sum) != testCase.want {
				t.Fatalf("the digest holds %d bytes, want %d", len(sum), testCase.want)
			}

			params, err := testCase.algorithm.Params()
			if err != nil {
				t.Fatalf("Params() error = %v", err)
			}

			if params.OutputSize != len(sum) {
				t.Fatalf(
					"OutputSize = %d, want the length of the digest %d",
					params.OutputSize,
					len(sum),
				)
			}
		})
	}
}

// The block size of a digest is the rate of the sponge of its algorithm.
func TestAlgorithmBlockSizes(t *testing.T) {
	testCases := []struct {
		algorithm hash.Algorithm
		want      int
	}{
		{hash.AlgSHA3_256, 136},
		{hash.AlgSHA3_384, 104},
	}

	for _, testCase := range testCases {
		t.Run(testCase.algorithm.String(), func(t *testing.T) {
			digest, err := testCase.algorithm.NewDigest()
			if err != nil {
				t.Fatalf("NewDigest() error = %v", err)
			}

			if got := digest.BlockSize(); got != testCase.want {
				t.Fatalf("BlockSize() = %d, want %d", got, testCase.want)
			}

			params, err := testCase.algorithm.Params()
			if err != nil {
				t.Fatalf("Params() error = %v", err)
			}

			if params.Rate != params.BlockSize {
				t.Fatalf(
					"Rate = %d, want the block size %d",
					params.Rate,
					params.BlockSize,
				)
			}

			if params.Rate != digest.BlockSize() {
				t.Fatalf(
					"Rate = %d, want the block size of the digest %d",
					params.Rate,
					digest.BlockSize(),
				)
			}
		})
	}
}

// The registry returns the algorithm of a known identifier.
func TestAlgorithmFromID(t *testing.T) {
	testCases := []struct {
		id   uint8
		want hash.Algorithm
	}{
		{0x00, hash.AlgSHA3_256},
		{0x01, hash.AlgSHA3_384},
	}

	for _, testCase := range testCases {
		t.Run(testCase.want.String(), func(t *testing.T) {
			got, err := hash.AlgorithmFromID(testCase.id)
			if err != nil {
				t.Fatalf("AlgorithmFromID() error = %v", err)
			}

			if got != testCase.want {
				t.Fatalf(
					"AlgorithmFromID(0x%02x) = 0x%02x, want 0x%02x",
					testCase.id,
					uint8(got),
					uint8(testCase.want),
				)
			}
		})
	}
}

// The registry rejects an identifier that it does not hold.
func TestUnknownAlgorithmIsRejected(t *testing.T) {
	for _, id := range []uint8{0x02, 0x7f, 0xff} {
		t.Run(fmt.Sprintf("0x%02x", id), func(t *testing.T) {
			algorithm := hash.Algorithm(id)

			if algorithm.Valid() {
				t.Fatalf("Valid() = true for the identifier 0x%02x", id)
			}

			if _, err := algorithm.Params(); !errors.Is(err, hash.ErrUnknownAlgorithm) {
				t.Fatalf(
					"Params() error = %v, want ErrUnknownAlgorithm",
					err,
				)
			}

			if _, err := algorithm.NewDigest(); !errors.Is(err, hash.ErrUnknownAlgorithm) {
				t.Fatalf(
					"NewDigest() error = %v, want ErrUnknownAlgorithm",
					err,
				)
			}

			if _, err := hash.AlgorithmFromID(id); !errors.Is(err, hash.ErrUnknownAlgorithm) {
				t.Fatalf(
					"AlgorithmFromID() error = %v, want ErrUnknownAlgorithm",
					err,
				)
			}
		})
	}
}

// The digest of an algorithm matches the known answers of the algorithm.
func TestNewDigestMatchesTheKnownAnswers(t *testing.T) {
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index)
	}

	testCases := []struct {
		name     string
		prefix   string
		payloads [][]byte
		want     string
	}{
		{
			name:     "a payload without a prefix",
			payloads: [][]byte{[]byte("abc")},
			want:     katSHA3_384ABC,
		},
		{
			name:   "block hash prefix",
			prefix: hash.BlockHashPrefix,
			want:   katSHA3_384BlockHash,
		},
		{
			name:     "smt empty with the depth zero",
			prefix:   hash.SMTEmptyPrefix,
			payloads: [][]byte{algorithmUint64(0)},
			want:     katSHA3_384SMTEmptyZero,
		},
		{
			name:     "smt empty with the greatest legacy depth",
			prefix:   hash.SMTEmptyPrefix,
			payloads: [][]byte{algorithmUint64(255)},
			want:     katSHA3_384SMTEmptyMax,
		},
		{
			name:     "smt leaf with a key and a value",
			prefix:   hash.SMTLeafPrefix,
			payloads: [][]byte{key, []byte("value")},
			want:     katSHA3_384SMTLeafKeyValue,
		},
		{
			name:   "smt node with a depth and two hashes",
			prefix: hash.SMTNodePrefix,
			payloads: [][]byte{
				algorithmUint64(0),
				make([]byte, 48),
				make([]byte, 48),
			},
			want: katSHA3_384SMTNodeDepth,
		},
		{
			name:     "a payload of two blocks",
			payloads: [][]byte{make([]byte, 200)},
			want:     katSHA3_384ZerosTwoBlocks,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			digest, err := hash.AlgSHA3_384.NewDigest()
			if err != nil {
				t.Fatalf("NewDigest() error = %v", err)
			}

			if testCase.prefix != "" {
				digest.Write([]byte(testCase.prefix))
			}

			for _, payload := range testCase.payloads {
				digest.Write(payload)
			}

			got := algorithmHex(digest.Sum(nil))

			if got != testCase.want {
				t.Fatalf("the digest = %s, want %s", got, testCase.want)
			}
		})
	}
}

// The registry does not change the known answers of the SHA3-256 algorithm.
//
// The digest of the registry holds the same bytes as the digest of the
// package returns today, for the same prefix and the same payloads.
func TestTheRegistryDoesNotChangeTheKnownAnswers(t *testing.T) {
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index)
	}

	testCases := []struct {
		name     string
		prefix   string
		payloads [][]byte
		want     string
	}{
		{
			name:   "block hash prefix",
			prefix: hash.BlockHashPrefix,
			want:   katBlockHashPrefix,
		},
		{
			name:     "merkle leaf with a payload",
			prefix:   hash.MerkleLeafPrefix,
			payloads: [][]byte{[]byte("abc")},
			want:     katMerkleLeafABC,
		},
		{
			name:     "smt leaf with a key and a value",
			prefix:   hash.SMTLeafPrefix,
			payloads: [][]byte{key, []byte("value")},
			want:     katSMTLeafKeyValue,
		},
		{
			name:   "smt node with a depth and two hashes",
			prefix: hash.SMTNodePrefix,
			payloads: [][]byte{
				algorithmUint64(0),
				make([]byte, 32),
				make([]byte, 32),
			},
			want: katSMTNodeDepthChild,
		},
		{
			name:     "smt empty with the depth zero",
			prefix:   hash.SMTEmptyPrefix,
			payloads: [][]byte{algorithmUint64(0)},
			want:     katSMTEmptyDepthZero,
		},
		{
			name:     "smt empty with the greatest depth",
			prefix:   hash.SMTEmptyPrefix,
			payloads: [][]byte{algorithmUint64(255)},
			want:     katSMTEmptyDepthMax,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			digest, err := hash.AlgSHA3_256.NewDigest()
			if err != nil {
				t.Fatalf("NewDigest() error = %v", err)
			}

			digest.Write([]byte(testCase.prefix))

			for _, payload := range testCase.payloads {
				digest.Write(payload)
			}

			got := algorithmHex(digest.Sum(nil))

			if got != testCase.want {
				t.Fatalf("the digest = %s, want %s", got, testCase.want)
			}

			if got != hashHex(hash.Sum256(testCase.prefix, testCase.payloads...)) {
				t.Fatalf(
					"the digest of the registry = %s, want the digest of the package %s",
					got,
					hashHex(hash.Sum256(testCase.prefix, testCase.payloads...)),
				)
			}
		})
	}
}

// A repeated query does not change the registry.
func TestRepeatedQueriesDoNotChangeTheRegistry(t *testing.T) {
	first := hash.Algorithms()

	for range 100 {
		got := hash.Algorithms()

		if len(got) != len(first) {
			t.Fatalf("the registry holds %d algorithms, want %d", len(got), len(first))
		}

		for index := range got {
			if got[index] != first[index] {
				t.Fatalf(
					"the algorithm %d is 0x%02x, want 0x%02x",
					index,
					uint8(got[index]),
					uint8(first[index]),
				)
			}
		}
	}

	// The returned slice is a copy, changing it does not change the
	// registry.
	first[0] = hash.Algorithm(0xfe)

	second := hash.Algorithms()

	if second[0] != hash.AlgSHA3_256 {
		t.Fatalf(
			"the first algorithm is 0x%02x, want 0x%02x",
			uint8(second[0]),
			uint8(hash.AlgSHA3_256),
		)
	}

	// The parameters of an algorithm never change.
	params, err := hash.AlgSHA3_384.Params()
	if err != nil {
		t.Fatalf("Params() error = %v", err)
	}

	params.OutputSize = 1
	params.Legacy = true

	again, err := hash.AlgSHA3_384.Params()
	if err != nil {
		t.Fatalf("Params() error = %v", err)
	}

	if again.OutputSize != 48 {
		t.Fatalf("OutputSize = %d, want 48", again.OutputSize)
	}

	if again.Legacy {
		t.Fatal("Legacy = true, want false")
	}
}

// Two digests of the same algorithm stand apart from each other.
func TestNewDigestReturnsIndependentHashes(t *testing.T) {
	first, err := hash.AlgSHA3_384.NewDigest()
	if err != nil {
		t.Fatalf("NewDigest() error = %v", err)
	}

	second, err := hash.AlgSHA3_384.NewDigest()
	if err != nil {
		t.Fatalf("NewDigest() error = %v", err)
	}

	first.Write([]byte("abc"))

	if bytes.Equal(first.Sum(nil), second.Sum(nil)) {
		t.Fatal("the two digests hold the same bytes")
	}
}

// The name of an algorithm holds the name of the algorithm.
func TestAlgorithmString(t *testing.T) {
	testCases := []struct {
		algorithm hash.Algorithm
		want      string
	}{
		{hash.AlgSHA3_256, "SHA3-256"},
		{hash.AlgSHA3_384, "SHA3-384"},
		{hash.Algorithm(0x02), "PQChain hash algorithm 0x02"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.want, func(t *testing.T) {
			if got := testCase.algorithm.String(); got != testCase.want {
				t.Fatalf("String() = %q, want %q", got, testCase.want)
			}
		})
	}
}
