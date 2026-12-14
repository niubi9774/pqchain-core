package hash

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/sha3"
)

// The prefixes of the second generation of the chain with the bytes and the
// length they must hold.
//
// The values are the frozen values of the phase 5D-4C-S2-R2. Every value was
// computed independently of this package.
var domainsV2PrefixCases = []struct {
	name   string
	prefix string
	hex    string
	length int
}{
	{
		name:   "TransactionHashPrefixV2",
		prefix: TransactionHashPrefixV2,
		hex:    "5051434841494e2d54582d484153482d563200",
		length: 19,
	},
	{
		name:   "AddressPrefixV2",
		prefix: AddressPrefixV2,
		hex:    "5051434841494e2d414444524553532d563200",
		length: 19,
	},
	{
		name:   "TransactionSigningPrefixV2",
		prefix: TransactionSigningPrefixV2,
		hex:    "5051434841494e2d54582d5349474e2d563200",
		length: 19,
	},
	{
		name:   "MerkleLeafPrefixV2",
		prefix: MerkleLeafPrefixV2,
		hex:    "5051434841494e2d4d45524b4c452d4c4541462d563200",
		length: 23,
	},
	{
		name:   "MerkleNodePrefixV2",
		prefix: MerkleNodePrefixV2,
		hex:    "5051434841494e2d4d45524b4c452d4e4f44452d563200",
		length: 23,
	},
	{
		name:   "MerklePromotePrefixV2",
		prefix: MerklePromotePrefixV2,
		hex:    "5051434841494e2d4d45524b4c452d50524f4d4f54452d563200",
		length: 26,
	},
	{
		name:   "MerkleEmptyPrefixV2",
		prefix: MerkleEmptyPrefixV2,
		hex:    "5051434841494e2d4d45524b4c452d454d5054592d563200",
		length: 24,
	},
	{
		name:   "SMTLeafPrefixV2",
		prefix: SMTLeafPrefixV2,
		hex:    "5051434841494e2d534d542d4c4541462d563200",
		length: 20,
	},
	{
		name:   "SMTNodePrefixV2",
		prefix: SMTNodePrefixV2,
		hex:    "5051434841494e2d534d542d4e4f44452d563200",
		length: 20,
	},
	{
		name:   "SMTEmptyPrefixV2",
		prefix: SMTEmptyPrefixV2,
		hex:    "5051434841494e2d534d542d454d5054592d563200",
		length: 21,
	},
	{
		name:   "StateRootPrefixV2",
		prefix: StateRootPrefixV2,
		hex:    "5051434841494e2d53544154452d524f4f542d563200",
		length: 22,
	},
	{
		name:   "BlockHashPrefixV2",
		prefix: BlockHashPrefixV2,
		hex:    "5051434841494e2d424c4f434b2d484153482d563200",
		length: 22,
	},
}

// The prefixes of the first generation of the chain.
//
// The eight prefixes of the crypto/hash package are used as they are. The
// three prefixes of the crypto/transaction package are unexported, the test
// repeats their frozen bytes.
//
// The test never changes a prefix of the first generation, it only reads it.
var domainsV1PrefixCases = []struct {
	name   string
	prefix string
}{
	{"BlockHashPrefix", BlockHashPrefix},
	{"MerkleLeafPrefix", MerkleLeafPrefix},
	{"MerkleNodePrefix", MerkleNodePrefix},
	{"MerklePromotePrefix", MerklePromotePrefix},
	{"MerkleEmptyPrefix", MerkleEmptyPrefix},
	{"SMTLeafPrefix", SMTLeafPrefix},
	{"SMTNodePrefix", SMTNodePrefix},
	{"SMTEmptyPrefix", SMTEmptyPrefix},
	{
		"addressDerivationPrefix",
		"PQCHAIN-ADDRESS-V1\x00",
	},
	{
		"signingPreimagePrefix",
		"PQCHAIN-TX-SIGN-V1\x00",
	},
	{
		"transactionHashPrefix",
		"PQCHAIN-TX-HASH-V1\x00",
	},
}

// syntheticBytes returns n bytes where the byte at the index i is i modulo
// modulus.
func syntheticBytes(n int, modulus int) []byte {
	out := make([]byte, n)

	for i := range out {
		out[i] = byte(i % modulus)
	}

	return out
}

// syntheticRange returns n bytes that hold the values from first to
// first+n-1.
func syntheticRange(first byte, n int) []byte {
	out := make([]byte, n)

	for i := range out {
		out[i] = first + byte(i)
	}

	return out
}

// syntheticDescending returns n bytes where the byte at the index i is 255-i.
func syntheticDescending(n int) []byte {
	out := make([]byte, n)

	for i := range out {
		out[i] = byte(255 - i)
	}

	return out
}

// syntheticU32 returns the big endian encoding of v.
func syntheticU32(v uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, v)

	return out
}

// syntheticU64 returns the big endian encoding of v.
func syntheticU64(v uint64) []byte {
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, v)

	return out
}

// syntheticTxIDPayload returns the synthetic payload of a signed transaction.
func syntheticTxIDPayload() []byte {
	return syntheticBytes(5393, 251)
}

// syntheticSignPayload returns the synthetic payload of a transaction.
func syntheticSignPayload() []byte {
	return syntheticBytes(132, 251)
}

// syntheticPublicKey returns the synthetic encoding of a public key.
func syntheticPublicKey() []byte {
	return syntheticBytes(1952, 256)
}

// syntheticLeft returns the synthetic hash of a left child.
func syntheticLeft() []byte {
	return syntheticRange(0x00, 48)
}

// syntheticRight returns the synthetic hash of a right child.
func syntheticRight() []byte {
	return syntheticRange(0x30, 48)
}

// syntheticChild returns the synthetic hash of a lone child.
func syntheticChild() []byte {
	return syntheticDescending(48)
}

// syntheticSMTKey returns the synthetic key of a leaf of the state tree.
func syntheticSMTKey() []byte {
	return syntheticRange(0x00, 48)
}

// syntheticSMTValue returns the synthetic value of a leaf of the state tree.
func syntheticSMTValue() []byte {
	return []byte("PQCHAIN-S3-SYNTHETIC-ACCOUNT-STATE")
}

// syntheticSMTRoot returns the synthetic hash of the root of the state tree.
func syntheticSMTRoot() []byte {
	return bytes.Repeat([]byte{0xa5}, 48)
}

// syntheticHeader returns the synthetic encoding of a block header.
func syntheticHeader() []byte {
	return []byte("PQCHAIN-S3-SYNTHETIC-HEADER")
}

// preimageOuterFrame builds a preimage that carries an outer length frame.
//
// The helper is a test helper only. The package holds no such function, the
// production preimages are built by the module that owns the purpose.
func preimageOuterFrame(prefix string, payload []byte) []byte {
	out := make([]byte, 0, len(prefix)+4+len(payload))
	out = append(out, prefix...)
	out = append(out, syntheticU32(uint32(len(payload)))...)
	out = append(out, payload...)

	return out
}

// preimageSMTLeaf builds the preimage of a leaf of the state tree.
//
// The helper is a test helper only. The length of the value belongs to the
// fields of the leaf, the preimage holds no outer length frame.
func preimageSMTLeaf(prefix string, key []byte, value []byte) []byte {
	out := make([]byte, 0, len(prefix)+len(key)+4+len(value))
	out = append(out, prefix...)
	out = append(out, key...)
	out = append(out, syntheticU32(uint32(len(value)))...)
	out = append(out, value...)

	return out
}

// sha3_384Hex returns the hexadecimal encoding of the SHA3-384 digest of the
// given bytes.
//
// The helper is a test helper only. The package holds no digest function for
// the second generation of the chain yet.
func sha3_384Hex(data []byte) string {
	digest := sha3.New384()
	digest.Write(data)

	return hex.EncodeToString(digest.Sum(nil))
}

// The prefixes of the second generation hold the expected bytes.
func TestDomainsV2PrefixBytes(t *testing.T) {
	for _, testCase := range domainsV2PrefixCases {
		t.Run(testCase.name, func(t *testing.T) {
			if got := len(testCase.prefix); got != testCase.length {
				t.Fatalf(
					"the prefix is %d bytes long, want %d",
					got,
					testCase.length,
				)
			}

			got := hex.EncodeToString([]byte(testCase.prefix))
			if got != testCase.hex {
				t.Fatalf("the prefix = %s, want %s", got, testCase.hex)
			}

			last := testCase.prefix[len(testCase.prefix)-1]
			if last != 0x00 {
				t.Fatalf("the last byte of the prefix is %02x, want 00", last)
			}

			before := testCase.prefix[len(testCase.prefix)-2]
			if before == 0x00 {
				t.Fatal("the prefix holds more than one trailing zero byte")
			}

			if testCase.prefix[0] != 'P' {
				t.Fatalf(
					"the first byte of the prefix is %02x, want 50",
					testCase.prefix[0],
				)
			}
		})
	}
}

// The prefixes of the second generation are different from each other.
func TestDomainsV2PrefixesAreDistinct(t *testing.T) {
	seen := make(map[string]string, len(domainsV2PrefixCases))

	for _, testCase := range domainsV2PrefixCases {
		if previous, ok := seen[testCase.prefix]; ok {
			t.Fatalf(
				"the prefixes %s and %s hold the same bytes",
				previous,
				testCase.name,
			)
		}

		seen[testCase.prefix] = testCase.name
	}
}

// The prefixes of the two generations never share a byte string.
func TestDomainsV2PrefixesDoNotOverlapV1(t *testing.T) {
	v1 := make(map[string]string, len(domainsV1PrefixCases))

	for _, testCase := range domainsV1PrefixCases {
		if previous, ok := v1[testCase.prefix]; ok {
			t.Fatalf(
				"the prefixes %s and %s hold the same bytes",
				previous,
				testCase.name,
			)
		}

		v1[testCase.prefix] = testCase.name
	}

	for _, testCase := range domainsV2PrefixCases {
		if previous, ok := v1[testCase.prefix]; ok {
			t.Fatalf(
				"the prefix %s of the second generation is the prefix %s of the first generation",
				testCase.name,
				previous,
			)
		}
	}
}

// The digests of the synthetic preimages match the known answers.
func TestDomainsV2SyntheticKnownAnswers(t *testing.T) {
	testCases := []struct {
		name     string
		preimage func() []byte
		want     string
	}{
		{
			name: "transaction ID",
			preimage: func() []byte {
				return preimageOuterFrame(
					TransactionHashPrefixV2,
					syntheticTxIDPayload(),
				)
			},
			want: "5d33c315ab5833496ae02209f5ca667f0252befcc9019bb0cd6d8dfe491d3ab59" +
				"ad290ef24a585e1c6c1cac65682ce93",
		},
		{
			name: "address",
			preimage: func() []byte {
				out := make([]byte, 0, len(AddressPrefixV2)+1952)
				out = append(out, AddressPrefixV2...)
				out = append(out, syntheticPublicKey()...)

				return out
			},
			want: "c4b1c49400582b945354886573a1448ea0f46f57a0e24238d7d38477e0a2eaa2" +
				"bd72bc735ea83da7ce4535b59022fafa",
		},
		{
			name: "transaction signing",
			preimage: func() []byte {
				return preimageOuterFrame(
					TransactionSigningPrefixV2,
					syntheticSignPayload(),
				)
			},
			want: "dc75cab1f00f9ae4e4ba3a21cde5c9f486bc80c5682aefdc842f3479086ff9adf" +
				"66ded4f3e711e042fed2922797dd5a8",
		},
		{
			name: "merkle leaf",
			preimage: func() []byte {
				return preimageOuterFrame(
					MerkleLeafPrefixV2,
					syntheticTxIDPayload(),
				)
			},
			want: "ae97013ba629c4009dd14b4086b0811e2ffa84d8659774b02d048284e6152377" +
				"0ce044374812912d91683458f0b80884",
		},
		{
			name: "merkle internal node",
			preimage: func() []byte {
				out := make([]byte, 0, len(MerkleNodePrefixV2)+96)
				out = append(out, MerkleNodePrefixV2...)
				out = append(out, syntheticLeft()...)
				out = append(out, syntheticRight()...)

				return out
			},
			want: "82d8b9060f31188bf70f96f69d8656d59f65e6138f679864bc093b86a689242b" +
				"4c81d5c8d0316b6779e139ae3fac3812",
		},
		{
			name: "merkle promote",
			preimage: func() []byte {
				out := make([]byte, 0, len(MerklePromotePrefixV2)+48)
				out = append(out, MerklePromotePrefixV2...)
				out = append(out, syntheticChild()...)

				return out
			},
			want: "3c2d20f1f95e90b8c9f4a222b5bfcddc69c91a62c3e6665d79e2d1202648a346" +
				"58a396c954a6a788fb4a609a95b25bc0",
		},
		{
			name: "merkle empty root",
			preimage: func() []byte {
				return []byte(MerkleEmptyPrefixV2)
			},
			want: "ae4da160ec1de050b0739296ac14dafc972019e6022514811ff46db7cfee8da8f" +
				"d7045945667e30285e9b522eff967b3",
		},
		{
			name: "smt leaf",
			preimage: func() []byte {
				return preimageSMTLeaf(
					SMTLeafPrefixV2,
					syntheticSMTKey(),
					syntheticSMTValue(),
				)
			},
			want: "06f2c05e889bfb99f7d6f655ab48f79f84892cc223cec5b1858d057b08854938" +
				"470286b8899e8119cf98c32b23307350",
		},
		{
			name: "smt internal node",
			preimage: func() []byte {
				out := make([]byte, 0, len(SMTNodePrefixV2)+104)
				out = append(out, SMTNodePrefixV2...)
				out = append(out, syntheticU64(383)...)
				out = append(out, syntheticLeft()...)
				out = append(out, syntheticRight()...)

				return out
			},
			want: "c09b96bb0b19e68e5b34d4d60e96d53e7f8780ff2a66a655080fb3b83ec6a91" +
				"e8714e055c66fb14dbaab1cc24d415b76",
		},
		{
			name: "smt empty",
			preimage: func() []byte {
				out := make([]byte, 0, len(SMTEmptyPrefixV2)+8)
				out = append(out, SMTEmptyPrefixV2...)
				out = append(out, syntheticU64(384)...)

				return out
			},
			want: "c6757d5dc49595caad7d07fd4a89365e62d87ceb707164d0c8310df2bb7811f8" +
				"f468fefb8166629557c3df99e76b40e4",
		},
		{
			name: "state root",
			preimage: func() []byte {
				out := make([]byte, 0, len(StateRootPrefixV2)+56)
				out = append(out, StateRootPrefixV2...)
				out = append(out, syntheticU64(0)...)
				out = append(out, syntheticSMTRoot()...)

				return out
			},
			want: "2e7b361a23feb6b04b21ac2c5c1d5b0cf6486c303d7fdd4cefba45263e377b25" +
				"5d9b22147365e31fec5746b61e667708",
		},
		{
			name: "block header hash",
			preimage: func() []byte {
				return preimageOuterFrame(
					BlockHashPrefixV2,
					syntheticHeader(),
				)
			},
			want: "4506958414093ff5fd33c49561af17bf8e0c62a977ede2ebb126b1a558d8cb6f" +
				"4e2fbdc4aa2cdf39a02d53d07cdaa13e",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			preimage := testCase.preimage()

			got := sha3_384Hex(preimage)
			if got != testCase.want {
				t.Fatalf("the digest = %s, want %s", got, testCase.want)
			}

			if len(got) != 96 {
				t.Fatalf(
					"the digest holds %d hexadecimal digits, want 96",
					len(got),
				)
			}
		})
	}
}

// The preimages of the domains of the first class carry an outer length
// frame.
func TestDomainsV2OuterLengthFrameLayout(t *testing.T) {
	testCases := []struct {
		name       string
		prefix     string
		payload    []byte
		wantLength uint32
	}{
		{
			name:       "transaction ID",
			prefix:     TransactionHashPrefixV2,
			payload:    syntheticTxIDPayload(),
			wantLength: 5393,
		},
		{
			name:       "transaction signing",
			prefix:     TransactionSigningPrefixV2,
			payload:    syntheticSignPayload(),
			wantLength: 132,
		},
		{
			name:       "merkle leaf",
			prefix:     MerkleLeafPrefixV2,
			payload:    syntheticTxIDPayload(),
			wantLength: 5393,
		},
		{
			name:       "block header hash",
			prefix:     BlockHashPrefixV2,
			payload:    syntheticHeader(),
			wantLength: uint32(len(syntheticHeader())),
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			preimage := preimageOuterFrame(testCase.prefix, testCase.payload)
			offset := len(testCase.prefix)

			if len(preimage) != offset+4+len(testCase.payload) {
				t.Fatalf(
					"the preimage is %d bytes long, want %d",
					len(preimage),
					offset+4+len(testCase.payload),
				)
			}

			frame := preimage[offset : offset+4]
			if !bytes.Equal(frame, syntheticU32(testCase.wantLength)) {
				t.Fatalf(
					"the length field = %x, want %x",
					frame,
					syntheticU32(testCase.wantLength),
				)
			}

			declared := binary.BigEndian.Uint32(frame)
			if declared != testCase.wantLength {
				t.Fatalf(
					"the declared length is %d, want %d",
					declared,
					testCase.wantLength,
				)
			}

			if int(declared) != len(testCase.payload) {
				t.Fatalf(
					"the declared length is %d, want the length of the payload %d",
					declared,
					len(testCase.payload),
				)
			}

			if !bytes.Equal(preimage[offset+4:], testCase.payload) {
				t.Fatal("the payload does not follow the length field")
			}
		})
	}
}

// The preimage of a leaf of the state tree carries an internal length field
// and no outer length frame.
func TestDomainsV2SMTLeafInternalLengthFrameLayout(t *testing.T) {
	key := syntheticSMTKey()
	value := syntheticSMTValue()
	preimage := preimageSMTLeaf(SMTLeafPrefixV2, key, value)
	offset := len(SMTLeafPrefixV2)

	if len(preimage) != offset+len(key)+4+len(value) {
		t.Fatalf(
			"the preimage is %d bytes long, want %d",
			len(preimage),
			offset+len(key)+4+len(value),
		)
	}

	// The bytes that follow the prefix are the whole key. They are not a
	// length field.
	if !bytes.Equal(preimage[offset:offset+len(key)], key) {
		t.Fatal("the key does not follow the prefix")
	}

	if bytes.Equal(
		preimage[offset:offset+4],
		syntheticU32(uint32(len(key)+4+len(value))),
	) {
		t.Fatal("the leaf holds an outer length frame")
	}

	// The length field of the value follows the key.
	frame := preimage[offset+len(key) : offset+len(key)+4]
	if !bytes.Equal(frame, syntheticU32(uint32(len(value)))) {
		t.Fatalf(
			"the length field of the value = %x, want %x",
			frame,
			syntheticU32(uint32(len(value))),
		)
	}

	declared := binary.BigEndian.Uint32(frame)
	if int(declared) != len(value) {
		t.Fatalf(
			"the declared length is %d, want the length of the value %d",
			declared,
			len(value),
		)
	}

	if !bytes.Equal(preimage[offset+len(key)+4:], value) {
		t.Fatal("the value does not follow the length field")
	}
}

// The preimages of the domains of the third class hold their fixed fields
// and no length frame at all.
func TestDomainsV2FixedFieldLayouts(t *testing.T) {
	testCases := []struct {
		name   string
		prefix string
		fields [][]byte
	}{
		{
			name:   "address",
			prefix: AddressPrefixV2,
			fields: [][]byte{syntheticPublicKey()},
		},
		{
			name:   "merkle internal node",
			prefix: MerkleNodePrefixV2,
			fields: [][]byte{syntheticLeft(), syntheticRight()},
		},
		{
			name:   "merkle promote",
			prefix: MerklePromotePrefixV2,
			fields: [][]byte{syntheticChild()},
		},
		{
			name:   "merkle empty root",
			prefix: MerkleEmptyPrefixV2,
			fields: nil,
		},
		{
			name:   "smt internal node",
			prefix: SMTNodePrefixV2,
			fields: [][]byte{syntheticU64(383), syntheticLeft(), syntheticRight()},
		},
		{
			name:   "smt empty",
			prefix: SMTEmptyPrefixV2,
			fields: [][]byte{syntheticU64(384)},
		},
		{
			name:   "state root",
			prefix: StateRootPrefixV2,
			fields: [][]byte{syntheticU64(0), syntheticSMTRoot()},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			preimage := make([]byte, 0, len(testCase.prefix)+256)
			preimage = append(preimage, testCase.prefix...)

			for _, field := range testCase.fields {
				preimage = append(preimage, field...)
			}

			want := len(testCase.prefix)
			for _, field := range testCase.fields {
				want += len(field)
			}

			// A length frame would add four bytes to the preimage. The
			// preimage holds the prefix and the fields and nothing else.
			if len(preimage) != want {
				t.Fatalf(
					"the preimage is %d bytes long, want %d",
					len(preimage),
					want,
				)
			}

			offset := len(testCase.prefix)
			for index, field := range testCase.fields {
				if !bytes.Equal(preimage[offset:offset+len(field)], field) {
					t.Fatalf(
						"the field %d does not hold the expected bytes",
						index,
					)
				}

				offset += len(field)
			}
		})
	}
}
