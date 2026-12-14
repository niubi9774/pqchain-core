package hash_test

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"github.com/pqchain/pqchain/crypto/hash"
)

// The known answers of the second generation of the chain. Every value is the
// SHA3-384 hash of the preimage of the domain it names. The values are the
// frozen values of the phase 5D-4C-S3.
const (
	katV2TransactionID      = "5d33c315ab5833496ae02209f5ca667f0252befcc9019bb0cd6d8dfe491d3ab59ad290ef24a585e1c6c1cac65682ce93"
	katV2Address            = "c4b1c49400582b945354886573a1448ea0f46f57a0e24238d7d38477e0a2eaa2bd72bc735ea83da7ce4535b59022fafa"
	katV2TransactionSigning = "dc75cab1f00f9ae4e4ba3a21cde5c9f486bc80c5682aefdc842f3479086ff9adf66ded4f3e711e042fed2922797dd5a8"
	katV2MerkleLeaf         = "ae97013ba629c4009dd14b4086b0811e2ffa84d8659774b02d048284e61523770ce044374812912d91683458f0b80884"
	katV2MerkleInternalNode = "82d8b9060f31188bf70f96f69d8656d59f65e6138f679864bc093b86a689242b4c81d5c8d0316b6779e139ae3fac3812"
	katV2MerklePromote      = "3c2d20f1f95e90b8c9f4a222b5bfcddc69c91a62c3e6665d79e2d1202648a34658a396c954a6a788fb4a609a95b25bc0"
	katV2MerkleEmptyRoot    = "ae4da160ec1de050b0739296ac14dafc972019e6022514811ff46db7cfee8da8fd7045945667e30285e9b522eff967b3"
	katV2SMTLeaf            = "06f2c05e889bfb99f7d6f655ab48f79f84892cc223cec5b1858d057b08854938470286b8899e8119cf98c32b23307350"
	katV2SMTInternalNode    = "c09b96bb0b19e68e5b34d4d60e96d53e7f8780ff2a66a655080fb3b83ec6a91e8714e055c66fb14dbaab1cc24d415b76"
	katV2SMTEmpty           = "c6757d5dc49595caad7d07fd4a89365e62d87ceb707164d0c8310df2bb7811f8f468fefb8166629557c3df99e76b40e4"
	katV2StateRoot          = "2e7b361a23feb6b04b21ac2c5c1d5b0cf6486c303d7fdd4cefba45263e377b255d9b22147365e31fec5746b61e667708"
	katV2BlockHeaderHash    = "4506958414093ff5fd33c49561af17bf8e0c62a977ede2ebb126b1a558d8cb6f4e2fbdc4aa2cdf39a02d53d07cdaa13e"

	// The known answer of the first generation. The value is the frozen value
	// of the phase 5D-4C-S1, it proves that the first generation of the chain
	// still hashes the same bytes.
	katV1MerkleEmptyRoot = "d04421456ace3fc4af1436ad5c7609aad27471cfc2aca193901b80877b056fa5"
)

// katBytes returns n bytes where the byte at the index i is i modulo modulus.
func katBytes(n int, modulus int) []byte {
	out := make([]byte, n)

	for i := range out {
		out[i] = byte(i % modulus)
	}

	return out
}

// katRange returns n bytes that hold the values from first to first+n-1.
func katRange(first byte, n int) []byte {
	out := make([]byte, n)

	for i := range out {
		out[i] = first + byte(i)
	}

	return out
}

// katDescending returns n bytes where the byte at the index i is 255-i.
func katDescending(n int) []byte {
	out := make([]byte, n)

	for i := range out {
		out[i] = byte(255 - i)
	}

	return out
}

// katU32 returns the big endian encoding of v.
func katU32(v uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, v)

	return out
}

// katU64 returns the big endian encoding of v.
func katU64(v uint64) []byte {
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, v)

	return out
}

// katJoin returns the concatenation of the given byte slices.
func katJoin(parts ...[]byte) []byte {
	var out []byte

	for _, part := range parts {
		out = append(out, part...)
	}

	return out
}

// katTxIDPayload returns the synthetic payload of a signed transaction.
func katTxIDPayload() []byte {
	return katBytes(5393, 251)
}

// katSignPayload returns the synthetic payload of a transaction.
func katSignPayload() []byte {
	return katBytes(132, 251)
}

// katPublicKey returns the synthetic encoding of a public key.
func katPublicKey() []byte {
	return katBytes(1952, 256)
}

// katLeft returns the synthetic hash of a left child.
func katLeft() []byte {
	return katRange(0x00, 48)
}

// katRight returns the synthetic hash of a right child.
func katRight() []byte {
	return katRange(0x30, 48)
}

// katChild returns the synthetic hash of a lone child.
func katChild() []byte {
	return katDescending(48)
}

// katSMTKey returns the synthetic key of a leaf of the state tree.
func katSMTKey() []byte {
	return katRange(0x00, 48)
}

// katSMTValue returns the synthetic value of a leaf of the state tree.
func katSMTValue() []byte {
	return []byte("PQCHAIN-S3-SYNTHETIC-ACCOUNT-STATE")
}

// katSMTRoot returns the synthetic hash of the root of the state tree.
func katSMTRoot() []byte {
	return bytes.Repeat([]byte{0xa5}, 48)
}

// katHeader returns the synthetic encoding of a block header.
func katHeader() []byte {
	return []byte("PQCHAIN-S3-SYNTHETIC-HEADER")
}

// katReference returns the SHA3-384 digest of the given bytes.
//
// The function uses the standard library as an independent reference. The
// production API of the package and the test never share a helper, a test that
// used the production helper would prove nothing.
func katReference(data []byte) []byte {
	digest := sha3.New384()
	digest.Write(data)

	return digest.Sum(nil)
}

// katReferenceHex returns the hexadecimal encoding of the SHA3-384 digest of
// the given bytes.
func katReferenceHex(data []byte) string {
	return hex.EncodeToString(katReference(data))
}

// hash384Hex returns the hexadecimal encoding of the given hash.
func hash384Hex(sum hash.Hash384) string {
	return hex.EncodeToString(sum[:])
}

// The digest of a domain of the second generation is the frozen known answer
// of the phase 5D-4C-S3.
func TestSum384MatchesTheFrozenKnownAnswers(t *testing.T) {
	testCases := []struct {
		name   string
		prefix string

		// payloads are the parts that the function receives. The function
		// concatenates them in the order they are given.
		payloads [][]byte

		// preimage is the byte string that the digest must stand for. The
		// test builds it by itself, it does not use the payloads.
		preimage []byte

		want string
	}{
		{
			name:     "transaction ID",
			prefix:   hash.TransactionHashPrefixV2,
			payloads: [][]byte{katU32(5393), katTxIDPayload()},
			preimage: katJoin(
				[]byte(hash.TransactionHashPrefixV2),
				katU32(5393),
				katTxIDPayload(),
			),
			want: katV2TransactionID,
		},
		{
			name:     "address",
			prefix:   hash.AddressPrefixV2,
			payloads: [][]byte{katPublicKey()},
			preimage: katJoin(
				[]byte(hash.AddressPrefixV2),
				katPublicKey(),
			),
			want: katV2Address,
		},
		{
			name:     "transaction signing",
			prefix:   hash.TransactionSigningPrefixV2,
			payloads: [][]byte{katU32(132), katSignPayload()},
			preimage: katJoin(
				[]byte(hash.TransactionSigningPrefixV2),
				katU32(132),
				katSignPayload(),
			),
			want: katV2TransactionSigning,
		},
		{
			name:     "merkle leaf",
			prefix:   hash.MerkleLeafPrefixV2,
			payloads: [][]byte{katU32(5393), katTxIDPayload()},
			preimage: katJoin(
				[]byte(hash.MerkleLeafPrefixV2),
				katU32(5393),
				katTxIDPayload(),
			),
			want: katV2MerkleLeaf,
		},
		{
			name:     "merkle internal node",
			prefix:   hash.MerkleNodePrefixV2,
			payloads: [][]byte{katLeft(), katRight()},
			preimage: katJoin(
				[]byte(hash.MerkleNodePrefixV2),
				katLeft(),
				katRight(),
			),
			want: katV2MerkleInternalNode,
		},
		{
			name:     "merkle promote",
			prefix:   hash.MerklePromotePrefixV2,
			payloads: [][]byte{katChild()},
			preimage: katJoin(
				[]byte(hash.MerklePromotePrefixV2),
				katChild(),
			),
			want: katV2MerklePromote,
		},
		{
			name:     "merkle empty root",
			prefix:   hash.MerkleEmptyPrefixV2,
			payloads: nil,
			preimage: []byte(hash.MerkleEmptyPrefixV2),
			want:     katV2MerkleEmptyRoot,
		},
		{
			name:   "smt leaf",
			prefix: hash.SMTLeafPrefixV2,
			payloads: [][]byte{
				katSMTKey(),
				katU32(uint32(len(katSMTValue()))),
				katSMTValue(),
			},
			preimage: katJoin(
				[]byte(hash.SMTLeafPrefixV2),
				katSMTKey(),
				katU32(uint32(len(katSMTValue()))),
				katSMTValue(),
			),
			want: katV2SMTLeaf,
		},
		{
			name:     "smt internal node",
			prefix:   hash.SMTNodePrefixV2,
			payloads: [][]byte{katU64(383), katLeft(), katRight()},
			preimage: katJoin(
				[]byte(hash.SMTNodePrefixV2),
				katU64(383),
				katLeft(),
				katRight(),
			),
			want: katV2SMTInternalNode,
		},
		{
			name:     "smt empty",
			prefix:   hash.SMTEmptyPrefixV2,
			payloads: [][]byte{katU64(384)},
			preimage: katJoin(
				[]byte(hash.SMTEmptyPrefixV2),
				katU64(384),
			),
			want: katV2SMTEmpty,
		},
		{
			name:     "state root",
			prefix:   hash.StateRootPrefixV2,
			payloads: [][]byte{katU64(0), katSMTRoot()},
			preimage: katJoin(
				[]byte(hash.StateRootPrefixV2),
				katU64(0),
				katSMTRoot(),
			),
			want: katV2StateRoot,
		},
		{
			name:     "block header hash",
			prefix:   hash.BlockHashPrefixV2,
			payloads: [][]byte{katU32(uint32(len(katHeader()))), katHeader()},
			preimage: katJoin(
				[]byte(hash.BlockHashPrefixV2),
				katU32(uint32(len(katHeader()))),
				katHeader(),
			),
			want: katV2BlockHeaderHash,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			got := hash384Hex(hash.Sum384(testCase.prefix, testCase.payloads...))
			if got != testCase.want {
				t.Fatalf("the digest = %s, want %s", got, testCase.want)
			}

			reference := katReferenceHex(testCase.preimage)
			if reference != testCase.want {
				t.Fatalf(
					"the reference digest = %s, want %s",
					reference,
					testCase.want,
				)
			}

			if got != reference {
				t.Fatalf(
					"the digest = %s, the reference digest = %s",
					got,
					reference,
				)
			}

			if len(testCase.want) != 96 {
				t.Fatalf(
					"the known answer holds %d hexadecimal digits, want 96",
					len(testCase.want),
				)
			}
		})
	}
}

// The function and the hash that it returns stand for the same bytes.
func TestSum384MatchesNew384(t *testing.T) {
	prefixes := []string{
		hash.TransactionHashPrefixV2,
		hash.MerkleNodePrefixV2,
		hash.SMTLeafPrefixV2,
		hash.StateRootPrefixV2,
	}
	payloads := [][]byte{katLeft(), katRight(), katU64(383)}

	for _, prefix := range prefixes {
		digest := hash.New384(prefix)

		for _, payload := range payloads {
			digest.Write(payload)
		}

		got := digest.Sum(nil)
		want := hash.Sum384(prefix, payloads...)

		if len(got) != hash.Hash384Size {
			t.Fatalf(
				"the digest holds %d bytes, want %d",
				len(got),
				hash.Hash384Size,
			)
		}

		if !bytes.Equal(got, want[:]) {
			t.Fatalf(
				"the digest of the hash = %x, the digest of the function = %x",
				got,
				want,
			)
		}
	}
}

// The order of the payloads is part of the preimage.
func TestSum384IsSensitiveToTheOrderOfThePayloads(t *testing.T) {
	first := []byte("PQCHAIN")
	second := []byte("-ORDER")

	forward := hash.Sum384(hash.MerkleNodePrefixV2, first, second)
	backward := hash.Sum384(hash.MerkleNodePrefixV2, second, first)

	if forward == backward {
		t.Fatal("the digests of two different orders are equal")
	}
}

// A hash without a payload stands for the prefix alone.
func TestSum384AcceptsAnEmptyPayloadList(t *testing.T) {
	got := hash384Hex(hash.Sum384(hash.MerkleEmptyPrefixV2))
	want := katReferenceHex([]byte(hash.MerkleEmptyPrefixV2))

	if got != want {
		t.Fatalf("the digest = %s, want %s", got, want)
	}

	if got != katV2MerkleEmptyRoot {
		t.Fatalf("the digest = %s, want %s", got, katV2MerkleEmptyRoot)
	}
}

// A payload that is nil and a payload that is empty hash as no bytes.
func TestSum384TreatsNilAndEmptyPayloadsAsNoBytes(t *testing.T) {
	base := hash.Sum384(hash.TransactionHashPrefixV2)
	withNil := hash.Sum384(hash.TransactionHashPrefixV2, nil)
	withEmpty := hash.Sum384(hash.TransactionHashPrefixV2, []byte{})

	if base != withNil {
		t.Fatal("a payload that is nil changed the digest")
	}

	if base != withEmpty {
		t.Fatal("a payload that is empty changed the digest")
	}
}

// The function does not change the payloads it receives.
func TestSum384DoesNotChangeThePayloads(t *testing.T) {
	payload := katTxIDPayload()
	before := bytes.Clone(payload)

	hash.Sum384(hash.TransactionHashPrefixV2, payload)

	if !bytes.Equal(payload, before) {
		t.Fatal("the payload was changed")
	}
}

// The function adds no length frame to the preimage.
func TestSum384AddsNoLengthFrame(t *testing.T) {
	prefix := hash.TransactionHashPrefixV2
	payload := katSignPayload()

	got := hash384Hex(hash.Sum384(prefix, payload))

	plain := katReferenceHex(katJoin([]byte(prefix), payload))
	if got != plain {
		t.Fatalf("the digest = %s, want %s", got, plain)
	}

	framed := katReferenceHex(
		katJoin([]byte(prefix), katU32(uint32(len(payload))), payload),
	)
	if got == framed {
		t.Fatal("the digest holds a length frame")
	}
}

// The hash that the function returns hashes the prefix.
func TestNew384HashesThePrefix(t *testing.T) {
	digest := hash.New384(hash.MerkleEmptyPrefixV2)

	got := hex.EncodeToString(digest.Sum(nil))
	want := katReferenceHex([]byte(hash.MerkleEmptyPrefixV2))

	if got != want {
		t.Fatalf("the digest = %s, want %s", got, want)
	}
}

// The hash produces 48 bytes.
func TestNew384ReturnsAHashOfTheExpectedSize(t *testing.T) {
	digest := hash.New384(hash.MerkleEmptyPrefixV2)

	if digest.Size() != hash.Hash384Size {
		t.Fatalf("the size = %d, want %d", digest.Size(), hash.Hash384Size)
	}

	if hash.Hash384Size != 48 {
		t.Fatalf("the size of a hash = %d, want 48", hash.Hash384Size)
	}

	if len(digest.Sum(nil)) != hash.Hash384Size {
		t.Fatalf(
			"the digest holds %d bytes, want %d",
			len(digest.Sum(nil)),
			hash.Hash384Size,
		)
	}
}

// The block size of the hash is the rate of the algorithm.
func TestNew384ReturnsTheBlockSizeOfTheAlgorithm(t *testing.T) {
	digest := hash.New384(hash.MerkleEmptyPrefixV2)

	if digest.BlockSize() != 104 {
		t.Fatalf("the block size = %d, want 104", digest.BlockSize())
	}

	params, err := hash.AlgSHA3_384.Params()
	if err != nil {
		t.Fatalf("the parameters of SHA3-384: %v", err)
	}

	if digest.BlockSize() != params.BlockSize {
		t.Fatalf(
			"the block size = %d, want %d",
			digest.BlockSize(),
			params.BlockSize,
		)
	}

	if hash.Hash384Size != params.OutputSize {
		t.Fatalf(
			"the size of a hash = %d, want %d",
			hash.Hash384Size,
			params.OutputSize,
		)
	}
}

// Every call of the function returns an independent hash.
func TestNew384ReturnsIndependentHashes(t *testing.T) {
	first := hash.New384(hash.MerkleNodePrefixV2)
	second := hash.New384(hash.MerkleNodePrefixV2)

	first.Write(katLeft())

	if bytes.Equal(first.Sum(nil), second.Sum(nil)) {
		t.Fatal("the two hashes hold the same digest")
	}

	want := katReferenceHex([]byte(hash.MerkleNodePrefixV2))
	if got := hex.EncodeToString(second.Sum(nil)); got != want {
		t.Fatalf("the digest of the second hash = %s, want %s", got, want)
	}
}

// A reset of the hash writes the prefix again.
func TestReset384KeepsThePrefix(t *testing.T) {
	digest := hash.New384(hash.MerkleEmptyPrefixV2)
	digest.Write(katLeft())

	digest.Reset()

	want := katReferenceHex([]byte(hash.MerkleEmptyPrefixV2))
	if got := hex.EncodeToString(digest.Sum(nil)); got != want {
		t.Fatalf("the digest after the reset = %s, want %s", got, want)
	}

	digest.Reset()

	if got := hex.EncodeToString(digest.Sum(nil)); got != want {
		t.Fatalf("the digest after the second reset = %s, want %s", got, want)
	}
}

// The call of Sum does not change the bytes that the hash holds.
func TestSum384DoesNotChangeTheStateOfTheHash(t *testing.T) {
	digest := hash.New384(hash.MerkleNodePrefixV2)
	digest.Write(katLeft())

	first := digest.Sum(nil)
	second := digest.Sum(nil)

	if !bytes.Equal(first, second) {
		t.Fatal("the two digests of the same hash are not equal")
	}

	digest.Write(katRight())

	third := digest.Sum(nil)
	if bytes.Equal(first, third) {
		t.Fatal("the digest did not change after a write")
	}

	want := hash.Sum384(hash.MerkleNodePrefixV2, katLeft(), katRight())
	if !bytes.Equal(third, want[:]) {
		t.Fatalf("the digest = %x, want %x", third, want)
	}
}

// The call of Sum appends the digest to the given slice.
func TestSum384AppendsToTheGivenSlice(t *testing.T) {
	digest := hash.New384(hash.MerkleEmptyPrefixV2)

	target := []byte{0xaa, 0xbb}
	got := digest.Sum(target)

	if len(got) != 2+hash.Hash384Size {
		t.Fatalf(
			"the slice holds %d bytes, want %d",
			len(got),
			2+hash.Hash384Size,
		)
	}

	if len(target) != 2 {
		t.Fatalf("the given slice holds %d bytes, want 2", len(target))
	}

	if got[0] != 0xaa || got[1] != 0xbb {
		t.Fatal("the given slice was changed")
	}

	want := katReference([]byte(hash.MerkleEmptyPrefixV2))
	if !bytes.Equal(got[2:], want) {
		t.Fatalf("the digest = %x, want %x", got[2:], want)
	}
}

// The function may be called by several goroutines at the same time.
func TestSum384IsSafeForConcurrentUse(t *testing.T) {
	want := hash.Sum384(hash.TransactionHashPrefixV2, katSignPayload())

	var wait sync.WaitGroup

	for i := 0; i < 16; i++ {
		wait.Add(1)

		go func() {
			defer wait.Done()

			for j := 0; j < 32; j++ {
				got := hash.Sum384(
					hash.TransactionHashPrefixV2,
					katSignPayload(),
				)
				if got != want {
					t.Error("the digest is not the expected one")

					return
				}
			}
		}()
	}

	wait.Wait()
}

// The function may be called by several goroutines at the same time.
func TestNew384IsSafeForConcurrentUse(t *testing.T) {
	want := katReferenceHex(
		katJoin([]byte(hash.MerkleNodePrefixV2), katLeft(), katRight()),
	)

	var wait sync.WaitGroup

	for i := 0; i < 16; i++ {
		wait.Add(1)

		go func() {
			defer wait.Done()

			for j := 0; j < 32; j++ {
				digest := hash.New384(hash.MerkleNodePrefixV2)
				digest.Write(katLeft())
				digest.Write(katRight())

				got := hex.EncodeToString(digest.Sum(nil))
				if got != want {
					t.Error("the digest is not the expected one")

					return
				}
			}
		}()
	}

	wait.Wait()
}

// The hash is a fixed size array of 48 bytes.
func TestHash384IsAFixedSizeArray(t *testing.T) {
	var sum hash.Hash384

	if len(sum) != hash.Hash384Size {
		t.Fatalf("the hash holds %d bytes, want %d", len(sum), hash.Hash384Size)
	}

	for _, value := range sum {
		if value != 0 {
			t.Fatal("the zero value of the hash holds a byte that is not zero")
		}
	}

	first := hash.Hash384{}
	second := hash.Hash384{}
	first[0] = 0x01

	if first == second {
		t.Fatal("two different hashes are equal")
	}

	values := map[hash.Hash384]int{first: 1}
	if values[second] != 0 {
		t.Fatal("the hash is not a valid key of a map")
	}

	if values[first] != 1 {
		t.Fatal("the hash is not a valid key of a map")
	}
}

// The hash of the second generation and the hash of the first generation are
// two different named types.
func TestHash384AndHashAreDifferentNamedTypes(t *testing.T) {
	hash384Type := reflect.TypeOf(hash.Hash384{})
	hashType := reflect.TypeOf(hash.Hash{})

	if hash384Type.Name() != "Hash384" {
		t.Fatalf("the name of the type = %s, want Hash384", hash384Type.Name())
	}

	if hashType.Name() != "Hash" {
		t.Fatalf("the name of the type = %s, want Hash", hashType.Name())
	}

	if hash384Type == hashType {
		t.Fatal("the two types are the same")
	}

	if hash384Type.Kind() != reflect.Array {
		t.Fatalf("the kind of the type = %s, want array", hash384Type.Kind())
	}

	if hash384Type.Len() != 48 {
		t.Fatalf("the length of the type = %d, want 48", hash384Type.Len())
	}

	if hashType.Len() != 32 {
		t.Fatalf("the length of the type = %d, want 32", hashType.Len())
	}

	if hash.HashSize == hash.Hash384Size {
		t.Fatal("the two generations hold the same size")
	}

	if fmt.Sprintf("%T", hash.Hash384{}) != "hash.Hash384" {
		t.Fatalf(
			"the type of the value = %s, want hash.Hash384",
			fmt.Sprintf("%T", hash.Hash384{}),
		)
	}
}

// The hash that the function returns holds the digest of the algorithm of the
// registry.
func TestNew384MatchesTheRegisteredAlgorithm(t *testing.T) {
	prefix := hash.SMTLeafPrefixV2
	payload := katSMTKey()

	digest, err := hash.AlgSHA3_384.NewDigest()
	if err != nil {
		t.Fatalf("the digest of SHA3-384: %v", err)
	}

	digest.Write([]byte(prefix))
	digest.Write(payload)

	want := digest.Sum(nil)
	got := hash.Sum384(prefix, payload)

	if !bytes.Equal(got[:], want) {
		t.Fatalf("the digest = %x, want %x", got, want)
	}
}

// The first generation of the chain hashes the same bytes as it did before.
func TestTheFirstGenerationIsUnchanged(t *testing.T) {
	if hash.HashSize != 32 {
		t.Fatalf("the size of a hash = %d, want 32", hash.HashSize)
	}

	sum := hash.Sum256(hash.MerkleEmptyPrefix)
	got := hex.EncodeToString(sum[:])
	if got != katV1MerkleEmptyRoot {
		t.Fatalf("the digest = %s, want %s", got, katV1MerkleEmptyRoot)
	}
}
