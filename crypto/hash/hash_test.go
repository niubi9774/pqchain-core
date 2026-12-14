package hash_test

import (
	"bytes"
	"encoding/hex"
	stdhash "hash"
	"sync"
	"testing"

	"github.com/pqchain/pqchain/crypto/hash"
)

// The known answers of the package. Every value is the SHA3-256 hash of the
// prefix followed by the payloads it names.
const (
	katBlockHashPrefix    = "c64c2b9d9e5e4b423ff078932a18f405d28dc4b4368208e5b55cb38586d2884e"
	katMerkleLeafPrefix   = "a5f90ff76225d4314b01af732513e3933d5969ba382931c0597975eff36712be"
	katMerkleNodePrefix   = "be840c6e5fa1f5d1d760accbd7f7758a90fa45deb6a0cbe5e7d0cabd6763ec8b"
	katMerklePromotePre   = "2f25c6993229f2dd642692facfbc184081e11fb80bcf8bcf55aa0f042f52b4bb"
	katMerkleEmptyPrefix  = "d04421456ace3fc4af1436ad5c7609aad27471cfc2aca193901b80877b056fa5"
	katSMTLeafPrefix      = "7cea0e5cf1fdea5926e922fffe8b5dd57f804c9feebf3e26db97c90a3572bc56"
	katSMTNodePrefix      = "d9cce5cfe76d8df34464c838f4f00dea5335bef3665338f509f564e4201c5919"
	katSMTEmptyPrefix     = "6d30fda309b0b197d821a10f46806bba86a2088aa5ee77bd5fb5f0308c8db08c"
	katBlockHashABC       = "08457c198403ded74f63fb519380719de47d73dd0a430ed29a351aa3602f46fd"
	katMerkleLeafABC      = "ce8d46bad4fe65d7d4362f9a93d5c64f250b2e733e42e60b6fb0b37decaf8ecb"
	katMerkleLeafDEF      = "4f267c7dfc31f4d4127e719d2ab6790ad14496784c6b82dc6740e0d01d6b3b9d"
	katMerkleLeafABCDEF   = "9905b4c1521defb83f784b0ecac40f7dffdba48aa6cdb76676d90f9fd5881c5a"
	katMerkleLeafDEFABC   = "9681b77636cfabf54e7f77955ef625c3b5d0c59a700475d5c4364d89fb362f4d"
	katMerkleNodeABCDEF   = "9f9576973f5cc4e5c0622db0bbda37d73adf6db39c4337475bd4022936c5fc9d"
	katMerkleNodeDEFABC   = "4d4bd10a9c4995787e6f735e7b74399147b1157ab01067d28d57f7113ba26e1f"
	katMerklePromoteAB    = "a766e3ffb2628b8d1c6b6f1af98ca463d9bdc5a816ec8a79bff5f2c2fce62aa2"
	katMerklePromoteBA    = "61704070b899e70db6c2c5bcbb9f9f41cd0d8d08b35ca3ff131dec242b2bb1a4"
	katSMTLeafKeyValue    = "f0492383630a6ed53c7bddb86a1ae350f350d92aebc8bcd44fb86af3bb94b29e"
	katSMTLeafKeyValueExt = "77cd9736bc9c91403278e28230797d0d4372516ae2ee9e4451320eef4529cdb7"
	katSMTNodeDepthChild  = "954f687aee2831b1a07b41771966307c223622639aa5c9784f3b1da5b69988f2"
	katSMTEmptyDepthZero  = "05d3010ee2e3bd95b2a1a0c642c1bf2935f2e713a7315b93a24e36afb6531d71"
	katSMTEmptyDepthMax   = "a556bc880b5438968e7b94a9ac230ace934b8c044342d5e1de18e961ce82522c"
)

// prefixCase holds a prefix of the package with the bytes it must hold.
type prefixCase struct {
	name   string
	prefix string
	bytes  []byte
	length int
}

// The prefixes of the package with the bytes and the length they hold.
var prefixCases = []prefixCase{
	{
		name:   "BlockHashPrefix",
		prefix: hash.BlockHashPrefix,
		bytes: []byte{
			0x50, 0x51, 0x43, 0x48, 0x41, 0x49, 0x4e, 0x2d,
			0x42, 0x4c, 0x4f, 0x43, 0x4b, 0x2d, 0x48, 0x41,
			0x53, 0x48, 0x2d, 0x56, 0x31, 0x00,
		},
		length: 22,
	},
	{
		name:   "MerkleLeafPrefix",
		prefix: hash.MerkleLeafPrefix,
		bytes: []byte{
			0x50, 0x51, 0x43, 0x48, 0x41, 0x49, 0x4e, 0x2d,
			0x4d, 0x45, 0x52, 0x4b, 0x4c, 0x45, 0x2d, 0x4c,
			0x45, 0x41, 0x46, 0x2d, 0x56, 0x31, 0x00,
		},
		length: 23,
	},
	{
		name:   "MerkleNodePrefix",
		prefix: hash.MerkleNodePrefix,
		bytes: []byte{
			0x50, 0x51, 0x43, 0x48, 0x41, 0x49, 0x4e, 0x2d,
			0x4d, 0x45, 0x52, 0x4b, 0x4c, 0x45, 0x2d, 0x4e,
			0x4f, 0x44, 0x45, 0x2d, 0x56, 0x31, 0x00,
		},
		length: 23,
	},
	{
		name:   "MerklePromotePrefix",
		prefix: hash.MerklePromotePrefix,
		bytes: []byte{
			0x50, 0x51, 0x43, 0x48, 0x41, 0x49, 0x4e, 0x2d,
			0x4d, 0x45, 0x52, 0x4b, 0x4c, 0x45, 0x2d, 0x50,
			0x52, 0x4f, 0x4d, 0x4f, 0x54, 0x45, 0x2d, 0x56,
			0x31, 0x00,
		},
		length: 26,
	},
	{
		name:   "MerkleEmptyPrefix",
		prefix: hash.MerkleEmptyPrefix,
		bytes: []byte{
			0x50, 0x51, 0x43, 0x48, 0x41, 0x49, 0x4e, 0x2d,
			0x4d, 0x45, 0x52, 0x4b, 0x4c, 0x45, 0x2d, 0x45,
			0x4d, 0x50, 0x54, 0x59, 0x2d, 0x56, 0x31, 0x00,
		},
		length: 24,
	},
	{
		name:   "SMTLeafPrefix",
		prefix: hash.SMTLeafPrefix,
		bytes: []byte{
			0x50, 0x51, 0x43, 0x48, 0x41, 0x49, 0x4e, 0x2d,
			0x53, 0x4d, 0x54, 0x2d, 0x4c, 0x45, 0x41, 0x46,
			0x2d, 0x56, 0x31, 0x00,
		},
		length: 20,
	},
	{
		name:   "SMTNodePrefix",
		prefix: hash.SMTNodePrefix,
		bytes: []byte{
			0x50, 0x51, 0x43, 0x48, 0x41, 0x49, 0x4e, 0x2d,
			0x53, 0x4d, 0x54, 0x2d, 0x4e, 0x4f, 0x44, 0x45,
			0x2d, 0x56, 0x31, 0x00,
		},
		length: 20,
	},
	{
		name:   "SMTEmptyPrefix",
		prefix: hash.SMTEmptyPrefix,
		bytes: []byte{
			0x50, 0x51, 0x43, 0x48, 0x41, 0x49, 0x4e, 0x2d,
			0x53, 0x4d, 0x54, 0x2d, 0x45, 0x4d, 0x50, 0x54,
			0x59, 0x2d, 0x56, 0x31, 0x00,
		},
		length: 21,
	},
}

// hashHex returns the hexadecimal form of the given hash.
func hashHex(sum hash.Hash) string {
	return hex.EncodeToString(sum[:])
}

// The prefixes of the package hold the bytes they must hold.
func TestPrefixesHoldTheExpectedBytes(t *testing.T) {
	for _, testCase := range prefixCases {
		t.Run(testCase.name, func(t *testing.T) {
			got := []byte(testCase.prefix)

			if !bytes.Equal(got, testCase.bytes) {
				t.Fatalf("%s = %x, want %x", testCase.name, got, testCase.bytes)
			}
		})
	}
}

// The prefixes of the package hold the length they must hold.
func TestPrefixesHoldTheExpectedLengths(t *testing.T) {
	for _, testCase := range prefixCases {
		t.Run(testCase.name, func(t *testing.T) {
			got := len(testCase.prefix)

			if got != testCase.length {
				t.Fatalf("len(%s) = %d, want %d", testCase.name, got, testCase.length)
			}
		})
	}
}

// No two prefixes of the package hold the same bytes.
func TestPrefixesAreDistinct(t *testing.T) {
	for _, left := range prefixCases {
		for _, right := range prefixCases {
			if left.name == right.name {
				continue
			}

			if left.prefix == right.prefix {
				t.Fatalf("%s and %s hold the same bytes", left.name, right.name)
			}
		}
	}
}

// Every prefix of the package ends with a zero byte.
func TestPrefixesEndWithAZeroByte(t *testing.T) {
	for _, testCase := range prefixCases {
		t.Run(testCase.name, func(t *testing.T) {
			bytes := []byte(testCase.prefix)

			if len(bytes) == 0 {
				t.Fatalf("%s holds no byte", testCase.name)
			}

			if bytes[len(bytes)-1] != 0x00 {
				t.Fatalf(
					"%s ends with %#02x, want 0x00",
					testCase.name,
					bytes[len(bytes)-1],
				)
			}
		})
	}
}

// The function Sum256 returns the known answers of the package.
func TestSum256MatchesTheKnownAnswers(t *testing.T) {
	key := make([]byte, 32)

	for index := range key {
		key[index] = byte(index)
	}

	depth := make([]byte, 8)
	depthMax := make([]byte, 8)
	depthMax[7] = 255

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
			name:   "merkle leaf prefix",
			prefix: hash.MerkleLeafPrefix,
			want:   katMerkleLeafPrefix,
		},
		{
			name:   "merkle node prefix",
			prefix: hash.MerkleNodePrefix,
			want:   katMerkleNodePrefix,
		},
		{
			name:   "merkle promote prefix",
			prefix: hash.MerklePromotePrefix,
			want:   katMerklePromotePre,
		},
		{
			name:   "merkle empty prefix",
			prefix: hash.MerkleEmptyPrefix,
			want:   katMerkleEmptyPrefix,
		},
		{
			name:   "smt leaf prefix",
			prefix: hash.SMTLeafPrefix,
			want:   katSMTLeafPrefix,
		},
		{
			name:   "smt node prefix",
			prefix: hash.SMTNodePrefix,
			want:   katSMTNodePrefix,
		},
		{
			name:   "smt empty prefix",
			prefix: hash.SMTEmptyPrefix,
			want:   katSMTEmptyPrefix,
		},
		{
			name:     "block hash with a payload",
			prefix:   hash.BlockHashPrefix,
			payloads: [][]byte{[]byte("abc")},
			want:     katBlockHashABC,
		},
		{
			name:     "merkle leaf with a payload",
			prefix:   hash.MerkleLeafPrefix,
			payloads: [][]byte{[]byte("abc")},
			want:     katMerkleLeafABC,
		},
		{
			name:     "merkle leaf with a payload after a reset",
			prefix:   hash.MerkleLeafPrefix,
			payloads: [][]byte{[]byte("def")},
			want:     katMerkleLeafDEF,
		},
		{
			name:     "merkle leaf with two payloads",
			prefix:   hash.MerkleLeafPrefix,
			payloads: [][]byte{[]byte("abc"), []byte("def")},
			want:     katMerkleLeafABCDEF,
		},
		{
			name:     "merkle leaf with two payloads in the other order",
			prefix:   hash.MerkleLeafPrefix,
			payloads: [][]byte{[]byte("def"), []byte("abc")},
			want:     katMerkleLeafDEFABC,
		},
		{
			name:     "merkle node with two payloads",
			prefix:   hash.MerkleNodePrefix,
			payloads: [][]byte{[]byte("abc"), []byte("def")},
			want:     katMerkleNodeABCDEF,
		},
		{
			name:     "merkle node with two payloads in the other order",
			prefix:   hash.MerkleNodePrefix,
			payloads: [][]byte{[]byte("def"), []byte("abc")},
			want:     katMerkleNodeDEFABC,
		},
		{
			name:     "merkle promote with two payloads",
			prefix:   hash.MerklePromotePrefix,
			payloads: [][]byte{[]byte("a"), []byte("b")},
			want:     katMerklePromoteAB,
		},
		{
			name:     "merkle promote with two payloads in the other order",
			prefix:   hash.MerklePromotePrefix,
			payloads: [][]byte{[]byte("b"), []byte("a")},
			want:     katMerklePromoteBA,
		},
		{
			name:     "smt leaf with a key and a value",
			prefix:   hash.SMTLeafPrefix,
			payloads: [][]byte{key, []byte("value")},
			want:     katSMTLeafKeyValue,
		},
		{
			name:     "smt leaf with a key a value and an extra payload",
			prefix:   hash.SMTLeafPrefix,
			payloads: [][]byte{key, []byte("value"), []byte("extra")},
			want:     katSMTLeafKeyValueExt,
		},
		{
			name:     "smt node with a depth and two hashes",
			prefix:   hash.SMTNodePrefix,
			payloads: [][]byte{depth, make([]byte, 32), make([]byte, 32)},
			want:     katSMTNodeDepthChild,
		},
		{
			name:     "smt empty with the depth zero",
			prefix:   hash.SMTEmptyPrefix,
			payloads: [][]byte{depth},
			want:     katSMTEmptyDepthZero,
		},
		{
			name:     "smt empty with the greatest depth",
			prefix:   hash.SMTEmptyPrefix,
			payloads: [][]byte{depthMax},
			want:     katSMTEmptyDepthMax,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got := hashHex(hash.Sum256(testCase.prefix, testCase.payloads...))

			if got != testCase.want {
				t.Fatalf("Sum256() = %s, want %s", got, testCase.want)
			}
		})
	}
}

// The function Sum256 hashes the payloads in the order they are given.
func TestSum256HashesThePayloadsInTheGivenOrder(t *testing.T) {
	first := hashHex(hash.Sum256(hash.MerkleLeafPrefix, []byte("abc"), []byte("def")))
	second := hashHex(hash.Sum256(hash.MerkleLeafPrefix, []byte("def"), []byte("abc")))

	if first == second {
		t.Fatal("Sum256() returned the same hash for two different orders")
	}

	if first != katMerkleLeafABCDEF {
		t.Fatalf("Sum256() = %s, want %s", first, katMerkleLeafABCDEF)
	}

	if second != katMerkleLeafDEFABC {
		t.Fatalf("Sum256() = %s, want %s", second, katMerkleLeafDEFABC)
	}
}

// The function Sum256 accepts a call without any payload.
func TestSum256AcceptsAnEmptyPayloadList(t *testing.T) {
	withoutPayload := hashHex(hash.Sum256(hash.MerkleLeafPrefix))
	withNilPayload := hashHex(hash.Sum256(hash.MerkleLeafPrefix, nil))
	withEmptyPayload := hashHex(hash.Sum256(hash.MerkleLeafPrefix, []byte{}))

	if withoutPayload != katMerkleLeafPrefix {
		t.Fatalf("Sum256() = %s, want %s", withoutPayload, katMerkleLeafPrefix)
	}

	if withNilPayload != katMerkleLeafPrefix {
		t.Fatalf("Sum256() = %s, want %s", withNilPayload, katMerkleLeafPrefix)
	}

	if withEmptyPayload != katMerkleLeafPrefix {
		t.Fatalf("Sum256() = %s, want %s", withEmptyPayload, katMerkleLeafPrefix)
	}
}

// The function Sum256 does not change the payloads it hashes.
func TestSum256DoesNotChangeThePayloads(t *testing.T) {
	first := []byte{0x01, 0x02, 0x03}
	second := []byte{0x04, 0x05, 0x06}

	firstCopy := append([]byte(nil), first...)
	secondCopy := append([]byte(nil), second...)

	hash.Sum256(hash.SMTLeafPrefix, first, second)

	if !bytes.Equal(first, firstCopy) {
		t.Fatalf("the first payload changed to %x, want %x", first, firstCopy)
	}

	if !bytes.Equal(second, secondCopy) {
		t.Fatalf("the second payload changed to %x, want %x", second, secondCopy)
	}
}

// The function New writes the prefix to the hash it returns.
func TestNewHashesThePrefix(t *testing.T) {
	digest := hash.New(hash.BlockHashPrefix)

	if got := hashHex(hash.Hash(digest.Sum(nil))); got != katBlockHashPrefix {
		t.Fatalf("New() = %s, want %s", got, katBlockHashPrefix)
	}
}

// The function New returns a hash that implements the hash interface.
func TestNewReturnsAHashOfTheExpectedSize(t *testing.T) {
	var digest stdhash.Hash = hash.New(hash.BlockHashPrefix)

	if got := digest.Size(); got != hash.HashSize {
		t.Fatalf("Size() = %d, want %d", got, hash.HashSize)
	}

	if got := digest.BlockSize(); got != 136 {
		t.Fatalf("BlockSize() = %d, want 136", got)
	}
}

// Two hashes of the function New stand apart from each other.
func TestNewReturnsIndependentHashes(t *testing.T) {
	first := hash.New(hash.MerkleLeafPrefix)
	second := hash.New(hash.MerkleLeafPrefix)

	first.Write([]byte("abc"))

	if got := hashHex(hash.Hash(second.Sum(nil))); got != katMerkleLeafPrefix {
		t.Fatalf("the second hash = %s, want %s", got, katMerkleLeafPrefix)
	}

	if got := hashHex(hash.Hash(first.Sum(nil))); got != katMerkleLeafABC {
		t.Fatalf("the first hash = %s, want %s", got, katMerkleLeafABC)
	}
}

// A call of Reset keeps the prefix of the hash.
func TestResetKeepsThePrefix(t *testing.T) {
	digest := hash.New(hash.MerkleLeafPrefix)

	digest.Write([]byte("abc"))
	digest.Reset()
	digest.Write([]byte("def"))

	if got := hashHex(hash.Hash(digest.Sum(nil))); got != katMerkleLeafDEF {
		t.Fatalf("the hash after the reset = %s, want %s", got, katMerkleLeafDEF)
	}
}

// A call of Reset on a fresh hash keeps the prefix of the hash.
func TestResetOnAFreshHashKeepsThePrefix(t *testing.T) {
	digest := hash.New(hash.SMTEmptyPrefix)

	digest.Reset()

	if got := hashHex(hash.Hash(digest.Sum(nil))); got != katSMTEmptyPrefix {
		t.Fatalf("the hash after the reset = %s, want %s", got, katSMTEmptyPrefix)
	}
}

// A call of Sum does not change the bytes written to the hash.
func TestSumDoesNotChangeTheHash(t *testing.T) {
	digest := hash.New(hash.MerkleLeafPrefix)

	digest.Write([]byte("abc"))

	first := hashHex(hash.Hash(digest.Sum(nil)))

	digest.Write([]byte("def"))

	second := hashHex(hash.Hash(digest.Sum(nil)))

	if first != katMerkleLeafABC {
		t.Fatalf("the first hash = %s, want %s", first, katMerkleLeafABC)
	}

	if second != katMerkleLeafABCDEF {
		t.Fatalf("the second hash = %s, want %s", second, katMerkleLeafABCDEF)
	}
}

// A call of Sum appends the hash to the given slice.
func TestSumAppendsToTheGivenSlice(t *testing.T) {
	digest := hash.New(hash.BlockHashPrefix)

	target := []byte{0xaa, 0xbb}
	got := digest.Sum(target)

	if len(got) != len(target)+hash.HashSize {
		t.Fatalf("len(Sum()) = %d, want %d", len(got), len(target)+hash.HashSize)
	}

	if !bytes.Equal(got[:2], []byte{0xaa, 0xbb}) {
		t.Fatalf("Sum() = %x, want the given bytes first", got)
	}

	if got := hashHex(hash.Hash(got[2:])); got != katBlockHashPrefix {
		t.Fatalf("the appended hash = %s, want %s", got, katBlockHashPrefix)
	}
}

// The function Sum256 may be called by several goroutines at the same time.
func TestSum256IsSafeForConcurrentUse(t *testing.T) {
	const goroutines = 8
	const iterations = 25

	failures := make(chan string, goroutines*iterations)

	var group sync.WaitGroup

	for index := 0; index < goroutines; index++ {
		group.Add(1)

		go func() {
			defer group.Done()

			for round := 0; round < iterations; round++ {
				got := hashHex(hash.Sum256(hash.MerkleLeafPrefix, []byte("abc"), []byte("def")))

				if got != katMerkleLeafABCDEF {
					failures <- "Sum256() returned a wrong hash"

					return
				}
			}
		}()
	}

	group.Wait()
	close(failures)

	for message := range failures {
		t.Fatal(message)
	}
}

// The function New may be called by several goroutines at the same time.
func TestNewIsSafeForConcurrentUse(t *testing.T) {
	const goroutines = 8
	const iterations = 25

	failures := make(chan string, goroutines*iterations)

	var group sync.WaitGroup

	for index := 0; index < goroutines; index++ {
		group.Add(1)

		go func() {
			defer group.Done()

			for round := 0; round < iterations; round++ {
				digest := hash.New(hash.MerkleNodePrefix)
				digest.Write([]byte("abc"))
				digest.Write([]byte("def"))

				got := hashHex(hash.Hash(digest.Sum(nil)))

				if got != katMerkleNodeABCDEF {
					failures <- "New() returned a wrong hash"

					return
				}
			}
		}()
	}

	group.Wait()
	close(failures)

	for message := range failures {
		t.Fatal(message)
	}
}
