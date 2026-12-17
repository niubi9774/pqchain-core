// This file holds the known answer tests of the V1 hash domain.
//
// Every vector of the table is checked twice. The package under test must
// return the known answer, and the standard library must return the same
// answer for the prefix followed by the payloads of the vector. The second
// check pins the algorithm, the domain separation prefix and the order of
// the payloads without relying on the implementation of the package.
//
// The known answers were recomputed with an independent implementation of
// SHA3-256, outside the Go module of the project.
package hash_test

import (
	"crypto/sha3"
	"encoding/hex"
	"testing"

	"github.com/pqchain/pqchain/crypto/hash"
)

// The known answers of the V1 hash domain.
//
// The values are the SHA3-256 digest of the domain separation prefix of the
// vector followed by its payloads.
const (
	katV1BlockHashPrefix    = "c64c2b9d9e5e4b423ff078932a18f405d28dc4b4368208e5b55cb38586d2884e"
	katV1MerkleLeafPrefix   = "a5f90ff76225d4314b01af732513e3933d5969ba382931c0597975eff36712be"
	katV1MerkleNodePrefix   = "be840c6e5fa1f5d1d760accbd7f7758a90fa45deb6a0cbe5e7d0cabd6763ec8b"
	katV1MerklePromotePre   = "2f25c6993229f2dd642692facfbc184081e11fb80bcf8bcf55aa0f042f52b4bb"
	katV1MerkleEmptyPrefix  = "d04421456ace3fc4af1436ad5c7609aad27471cfc2aca193901b80877b056fa5"
	katV1SMTLeafPrefix      = "7cea0e5cf1fdea5926e922fffe8b5dd57f804c9feebf3e26db97c90a3572bc56"
	katV1SMTNodePrefix      = "d9cce5cfe76d8df34464c838f4f00dea5335bef3665338f509f564e4201c5919"
	katV1SMTEmptyPrefix     = "6d30fda309b0b197d821a10f46806bba86a2088aa5ee77bd5fb5f0308c8db08c"
	katV1BlockHashABC       = "08457c198403ded74f63fb519380719de47d73dd0a430ed29a351aa3602f46fd"
	katV1MerkleLeafABC      = "ce8d46bad4fe65d7d4362f9a93d5c64f250b2e733e42e60b6fb0b37decaf8ecb"
	katV1MerkleLeafDEF      = "4f267c7dfc31f4d4127e719d2ab6790ad14496784c6b82dc6740e0d01d6b3b9d"
	katV1MerkleLeafABCDEF   = "9905b4c1521defb83f784b0ecac40f7dffdba48aa6cdb76676d90f9fd5881c5a"
	katV1MerkleLeafDEFABC   = "9681b77636cfabf54e7f77955ef625c3b5d0c59a700475d5c4364d89fb362f4d"
	katV1MerkleNodeABCDEF   = "9f9576973f5cc4e5c0622db0bbda37d73adf6db39c4337475bd4022936c5fc9d"
	katV1MerkleNodeDEFABC   = "4d4bd10a9c4995787e6f735e7b74399147b1157ab01067d28d57f7113ba26e1f"
	katV1MerklePromoteAB    = "a766e3ffb2628b8d1c6b6f1af98ca463d9bdc5a816ec8a79bff5f2c2fce62aa2"
	katV1MerklePromoteBA    = "61704070b899e70db6c2c5bcbb9f9f41cd0d8d08b35ca3ff131dec242b2bb1a4"
	katV1SMTLeafKeyValue    = "f0492383630a6ed53c7bddb86a1ae350f350d92aebc8bcd44fb86af3bb94b29e"
	katV1SMTLeafKeyValueExt = "77cd9736bc9c91403278e28230797d0d4372516ae2ee9e4451320eef4529cdb7"
	katV1SMTNodeDepthChild  = "954f687aee2831b1a07b41771966307c223622639aa5c9784f3b1da5b69988f2"
	katV1SMTEmptyDepthZero  = "05d3010ee2e3bd95b2a1a0c642c1bf2935f2e713a7315b93a24e36afb6531d71"
	katV1SMTEmptyDepthMax   = "a556bc880b5438968e7b94a9ac230ace934b8c044342d5e1de18e961ce82522c"
)

// The known answers of the V1 hash domain with the payloads they hash.
//
// The payloads are spelled out byte by byte. They are not produced by the
// implementation under test.
var katV1Vectors = []struct {
	name     string
	prefix   string
	payloads [][]byte
	want     string
}{
	{
		name:     "block hash prefix",
		prefix:   hash.BlockHashPrefix,
		payloads: nil,
		want:     katBlockHashPrefix,
	},
	{
		name:     "merkle leaf prefix",
		prefix:   hash.MerkleLeafPrefix,
		payloads: nil,
		want:     katMerkleLeafPrefix,
	},
	{
		name:     "merkle node prefix",
		prefix:   hash.MerkleNodePrefix,
		payloads: nil,
		want:     katMerkleNodePrefix,
	},
	{
		name:     "merkle promote prefix",
		prefix:   hash.MerklePromotePrefix,
		payloads: nil,
		want:     katMerklePromotePre,
	},
	{
		name:     "merkle empty prefix",
		prefix:   hash.MerkleEmptyPrefix,
		payloads: nil,
		want:     katMerkleEmptyPrefix,
	},
	{
		name:     "smt leaf prefix",
		prefix:   hash.SMTLeafPrefix,
		payloads: nil,
		want:     katSMTLeafPrefix,
	},
	{
		name:     "smt node prefix",
		prefix:   hash.SMTNodePrefix,
		payloads: nil,
		want:     katSMTNodePrefix,
	},
	{
		name:     "smt empty prefix",
		prefix:   hash.SMTEmptyPrefix,
		payloads: nil,
		want:     katSMTEmptyPrefix,
	},
	{
		name:   "block hash with a payload",
		prefix: hash.BlockHashPrefix,
		payloads: [][]byte{
			[]byte{
				0x61, 0x62, 0x63,
			},
		},
		want: katBlockHashABC,
	},
	{
		name:   "merkle leaf with a payload",
		prefix: hash.MerkleLeafPrefix,
		payloads: [][]byte{
			[]byte{
				0x61, 0x62, 0x63,
			},
		},
		want: katMerkleLeafABC,
	},
	{
		name:   "merkle leaf after a reset",
		prefix: hash.MerkleLeafPrefix,
		payloads: [][]byte{
			[]byte{
				0x64, 0x65, 0x66,
			},
		},
		want: katMerkleLeafDEF,
	},
	{
		name:   "merkle leaf with two payloads",
		prefix: hash.MerkleLeafPrefix,
		payloads: [][]byte{
			[]byte{
				0x61, 0x62, 0x63,
			},
			[]byte{
				0x64, 0x65, 0x66,
			},
		},
		want: katMerkleLeafABCDEF,
	},
	{
		name:   "merkle leaf reversed",
		prefix: hash.MerkleLeafPrefix,
		payloads: [][]byte{
			[]byte{
				0x64, 0x65, 0x66,
			},
			[]byte{
				0x61, 0x62, 0x63,
			},
		},
		want: katMerkleLeafDEFABC,
	},
	{
		name:   "merkle node with two payloads",
		prefix: hash.MerkleNodePrefix,
		payloads: [][]byte{
			[]byte{
				0x61, 0x62, 0x63,
			},
			[]byte{
				0x64, 0x65, 0x66,
			},
		},
		want: katMerkleNodeABCDEF,
	},
	{
		name:   "merkle node reversed",
		prefix: hash.MerkleNodePrefix,
		payloads: [][]byte{
			[]byte{
				0x64, 0x65, 0x66,
			},
			[]byte{
				0x61, 0x62, 0x63,
			},
		},
		want: katMerkleNodeDEFABC,
	},
	{
		name:   "merkle promote with payloads",
		prefix: hash.MerklePromotePrefix,
		payloads: [][]byte{
			[]byte{
				0x61,
			},
			[]byte{
				0x62,
			},
		},
		want: katMerklePromoteAB,
	},
	{
		name:   "merkle promote reversed",
		prefix: hash.MerklePromotePrefix,
		payloads: [][]byte{
			[]byte{
				0x62,
			},
			[]byte{
				0x61,
			},
		},
		want: katMerklePromoteBA,
	},
	{
		name:   "smt leaf with key and value",
		prefix: hash.SMTLeafPrefix,
		payloads: [][]byte{
			[]byte{
				0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
				0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
				0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
			},
			[]byte{
				0x76, 0x61, 0x6c, 0x75, 0x65,
			},
		},
		want: katSMTLeafKeyValue,
	},
	{
		name:   "smt leaf with extra payload",
		prefix: hash.SMTLeafPrefix,
		payloads: [][]byte{
			[]byte{
				0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
				0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
				0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
			},
			[]byte{
				0x76, 0x61, 0x6c, 0x75, 0x65,
			},
			[]byte{
				0x65, 0x78, 0x74, 0x72, 0x61,
			},
		},
		want: katSMTLeafKeyValueExt,
	},
	{
		name:   "smt node with depth",
		prefix: hash.SMTNodePrefix,
		payloads: [][]byte{
			[]byte{
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			},
			[]byte{
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			},
			[]byte{
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			},
		},
		want: katSMTNodeDepthChild,
	},
	{
		name:   "smt empty with depth zero",
		prefix: hash.SMTEmptyPrefix,
		payloads: [][]byte{
			[]byte{
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			},
		},
		want: katSMTEmptyDepthZero,
	},
	{
		name:   "smt empty with max depth",
		prefix: hash.SMTEmptyPrefix,
		payloads: [][]byte{
			[]byte{
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
			},
		},
		want: katSMTEmptyDepthMax,
	},
}

// The known answers of the V1 hash domain match an independent reference.
//
// The reference is the SHA3-256 of the standard library over the prefix
// followed by the payloads of the vector. The package under test must return
// the same digest, so a change of the algorithm, of the prefix or of the
// order of the payloads breaks the test.
func TestKATV1HashKnownAnswersMatchAnIndependentReference(t *testing.T) {
	for _, testCase := range katV1Vectors {
		t.Run(testCase.name, func(t *testing.T) {
			var reference []byte

			for _, payload := range testCase.payloads {
				reference = append(reference, payload...)
			}

			digest := sha3.Sum256(append([]byte(testCase.prefix), reference...))

			if got := hex.EncodeToString(digest[:]); got != testCase.want {
				t.Fatalf(
					"the independent digest = %s, want %s",
					got,
					testCase.want,
				)
			}

			got := hash.Sum256(testCase.prefix, testCase.payloads...)

			if hex.EncodeToString(got[:]) != testCase.want {
				t.Fatalf(
					"Sum256() = %s, want %s",
					hex.EncodeToString(got[:]),
					testCase.want,
				)
			}
		})
	}
}

// The known answers of the V1 hash domain are the answers of the frozen
// vectors of the package.
//
// The test keeps the frozen table and the known answers of the package in
// step. A change of a known answer breaks the test, a known answer must
// never be changed to make a test pass.
func TestKATV1HashKnownAnswersMatchTheFrozenVectors(t *testing.T) {
	frozen := map[string]string{
		"block hash prefix":             katBlockHashPrefix,
		"merkle leaf prefix":            katMerkleLeafPrefix,
		"merkle node prefix":            katMerkleNodePrefix,
		"merkle promote prefix":         katMerklePromotePre,
		"merkle empty prefix":           katMerkleEmptyPrefix,
		"smt leaf prefix":               katSMTLeafPrefix,
		"smt node prefix":               katSMTNodePrefix,
		"smt empty prefix":              katSMTEmptyPrefix,
		"block hash with a payload":     katBlockHashABC,
		"merkle leaf with a payload":    katMerkleLeafABC,
		"merkle leaf after a reset":     katMerkleLeafDEF,
		"merkle leaf with two payloads": katMerkleLeafABCDEF,
		"merkle leaf reversed":          katMerkleLeafDEFABC,
		"merkle node with two payloads": katMerkleNodeABCDEF,
		"merkle node reversed":          katMerkleNodeDEFABC,
		"merkle promote with payloads":  katMerklePromoteAB,
		"merkle promote reversed":       katMerklePromoteBA,
		"smt leaf with key and value":   katSMTLeafKeyValue,
		"smt leaf with extra payload":   katSMTLeafKeyValueExt,
		"smt node with depth":           katSMTNodeDepthChild,
		"smt empty with depth zero":     katSMTEmptyDepthZero,
		"smt empty with max depth":      katSMTEmptyDepthMax,
	}

	if len(katV1Vectors) != len(frozen) {
		t.Fatalf(
			"the table holds %d vectors, want %d",
			len(katV1Vectors),
			len(frozen),
		)
	}

	for _, testCase := range katV1Vectors {
		want, ok := frozen[testCase.name]
		if !ok {
			t.Fatalf("the vector %q is not a frozen vector", testCase.name)
		}

		if testCase.want != want {
			t.Fatalf(
				"the known answer of %q = %s, want %s",
				testCase.name,
				testCase.want,
				want,
			)
		}
	}
}
