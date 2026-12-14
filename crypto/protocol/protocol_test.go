package protocol_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/pqchain/pqchain/crypto/hash"
	"github.com/pqchain/pqchain/crypto/protocol"
)

// The first version of the protocol accepts SHA3-256 only.
func TestV1AllowsSHA3_256(t *testing.T) {
	allowed := protocol.V1.AllowedAlgorithms()

	if len(allowed) != 1 {
		t.Fatalf("the version allows %d algorithms, want 1", len(allowed))
	}

	if allowed[0] != hash.AlgSHA3_256 {
		t.Fatalf(
			"the version allows 0x%02x, want 0x%02x",
			uint8(allowed[0]),
			uint8(hash.AlgSHA3_256),
		)
	}

	if err := protocol.V1.Validate(hash.AlgSHA3_256); err != nil {
		t.Fatalf("Validate() error = %v, want no error", err)
	}

	if !protocol.V1.Valid() {
		t.Fatal("Valid() = false, want true")
	}
}

// The second version of the protocol accepts SHA3-384 only.
func TestV2AllowsSHA3_384(t *testing.T) {
	allowed := protocol.V2.AllowedAlgorithms()

	if len(allowed) != 1 {
		t.Fatalf("the version allows %d algorithms, want 1", len(allowed))
	}

	if allowed[0] != hash.AlgSHA3_384 {
		t.Fatalf(
			"the version allows 0x%02x, want 0x%02x",
			uint8(allowed[0]),
			uint8(hash.AlgSHA3_384),
		)
	}

	if err := protocol.V2.Validate(hash.AlgSHA3_384); err != nil {
		t.Fatalf("Validate() error = %v, want no error", err)
	}

	if !protocol.V2.Valid() {
		t.Fatal("Valid() = false, want true")
	}
}

// The first version of the protocol rejects SHA3-384.
func TestV1RejectsSHA3_384(t *testing.T) {
	err := protocol.V1.Validate(hash.AlgSHA3_384)
	if !errors.Is(err, protocol.ErrHashAlgorithmMismatch) {
		t.Fatalf(
			"Validate() error = %v, want ErrHashAlgorithmMismatch",
			err,
		)
	}

	if errors.Is(err, protocol.ErrUnsupportedProtocolVersion) {
		t.Fatal("the error is also an unsupported version error")
	}

	if errors.Is(err, protocol.ErrUnknownHashAlgorithm) {
		t.Fatal("the error is also an unknown algorithm error")
	}
}

// The second version of the protocol rejects SHA3-256.
func TestV2RejectsSHA3_256(t *testing.T) {
	err := protocol.V2.Validate(hash.AlgSHA3_256)
	if !errors.Is(err, protocol.ErrHashAlgorithmMismatch) {
		t.Fatalf(
			"Validate() error = %v, want ErrHashAlgorithmMismatch",
			err,
		)
	}

	if errors.Is(err, protocol.ErrUnsupportedProtocolVersion) {
		t.Fatal("the error is also an unsupported version error")
	}

	if errors.Is(err, protocol.ErrUnknownHashAlgorithm) {
		t.Fatal("the error is also an unknown algorithm error")
	}
}

// A protocol version that is not registered is rejected.
func TestUnknownProtocolVersionIsRejected(t *testing.T) {
	for _, version := range []protocol.ProtocolVersion{0, 3, 0x7f, 0xff} {
		t.Run(fmt.Sprintf("0x%02x", uint8(version)), func(t *testing.T) {
			if version.Valid() {
				t.Fatalf("Valid() = true for the version 0x%02x", uint8(version))
			}

			if allowed := version.AllowedAlgorithms(); len(allowed) != 0 {
				t.Fatalf(
					"the version allows %d algorithms, want 0",
					len(allowed),
				)
			}

			err := version.Validate(hash.AlgSHA3_384)
			if !errors.Is(err, protocol.ErrUnsupportedProtocolVersion) {
				t.Fatalf(
					"Validate() error = %v, want ErrUnsupportedProtocolVersion",
					err,
				)
			}
		})
	}
}

// A hash algorithm that is not registered is rejected.
func TestUnknownHashAlgorithmIsRejected(t *testing.T) {
	for _, id := range []uint8{0x02, 0x7f, 0xff} {
		t.Run(fmt.Sprintf("0x%02x", id), func(t *testing.T) {
			algorithm := hash.Algorithm(id)

			err := protocol.V1.Validate(algorithm)
			if !errors.Is(err, protocol.ErrUnknownHashAlgorithm) {
				t.Fatalf(
					"Validate() error = %v, want ErrUnknownHashAlgorithm",
					err,
				)
			}

			if !errors.Is(err, hash.ErrUnknownAlgorithm) {
				t.Fatalf(
					"Validate() error = %v, want the error of the crypto/hash package",
					err,
				)
			}

			err = protocol.V2.Validate(algorithm)
			if !errors.Is(err, protocol.ErrUnknownHashAlgorithm) {
				t.Fatalf(
					"Validate() error = %v, want ErrUnknownHashAlgorithm",
					err,
				)
			}
		})
	}
}

// The mapping of a version to an algorithm is single valued.
func TestTheMappingIsUnique(t *testing.T) {
	seen := make(map[hash.Algorithm]protocol.ProtocolVersion)

	for _, version := range protocol.Versions() {
		allowed := version.AllowedAlgorithms()

		if len(allowed) != 1 {
			t.Fatalf(
				"the version %s allows %d algorithms, want 1",
				version,
				len(allowed),
			)
		}

		algorithm := allowed[0]

		if previous, ok := seen[algorithm]; ok {
			t.Fatalf(
				"the algorithm %s belongs to the versions %s and %s",
				algorithm,
				previous,
				version,
			)
		}

		seen[algorithm] = version

		if err := version.Validate(algorithm); err != nil {
			t.Fatalf("Validate() error = %v, want no error", err)
		}

		for _, other := range hash.Algorithms() {
			if other == algorithm {
				continue
			}

			err := version.Validate(other)
			if !errors.Is(err, protocol.ErrHashAlgorithmMismatch) {
				t.Fatalf(
					"Validate() error = %v, want ErrHashAlgorithmMismatch",
					err,
				)
			}
		}
	}

	if len(seen) != len(hash.Algorithms()) {
		t.Fatalf(
			"the registry maps %d algorithms, want %d",
			len(seen),
			len(hash.Algorithms()),
		)
	}
}

// The failures of the registry hold different errors.
func TestTheErrorsAreDistinct(t *testing.T) {
	if errors.Is(protocol.ErrUnsupportedProtocolVersion, protocol.ErrUnknownHashAlgorithm) {
		t.Fatal("the version error and the algorithm error are the same error")
	}

	if errors.Is(protocol.ErrUnsupportedProtocolVersion, protocol.ErrHashAlgorithmMismatch) {
		t.Fatal("the version error and the mismatch error are the same error")
	}

	if errors.Is(protocol.ErrUnknownHashAlgorithm, protocol.ErrHashAlgorithmMismatch) {
		t.Fatal("the algorithm error and the mismatch error are the same error")
	}
}

// A repeated query does not change the registry.
func TestRepeatedQueriesDoNotChangeTheRegistry(t *testing.T) {
	first := protocol.V2.AllowedAlgorithms()

	for range 100 {
		got := protocol.V2.AllowedAlgorithms()

		if len(got) != len(first) {
			t.Fatalf("the version allows %d algorithms, want %d", len(got), len(first))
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

	second := protocol.V2.AllowedAlgorithms()

	if second[0] != hash.AlgSHA3_384 {
		t.Fatalf(
			"the algorithm is 0x%02x, want 0x%02x",
			uint8(second[0]),
			uint8(hash.AlgSHA3_384),
		)
	}

	// The list of the versions is a copy as well.
	versions := protocol.Versions()
	versions[0] = protocol.ProtocolVersion(0xfe)

	again := protocol.Versions()

	if again[0] != protocol.V1 {
		t.Fatalf("the first version is %d, want 1", uint8(again[0]))
	}

	if len(again) != 2 {
		t.Fatalf("the registry holds %d versions, want 2", len(again))
	}
}

// The registry holds the versions of the protocol.
func TestVersions(t *testing.T) {
	versions := protocol.Versions()

	if len(versions) != 2 {
		t.Fatalf("the registry holds %d versions, want 2", len(versions))
	}

	if versions[0] != protocol.V1 {
		t.Fatalf("the first version is %d, want 1", uint8(versions[0]))
	}

	if versions[1] != protocol.V2 {
		t.Fatalf("the second version is %d, want 2", uint8(versions[1]))
	}
}

// The name of a version holds the name of the version.
func TestProtocolVersionString(t *testing.T) {
	testCases := []struct {
		version protocol.ProtocolVersion
		want    string
	}{
		{protocol.V1, "V1"},
		{protocol.V2, "V2"},
		{protocol.ProtocolVersion(0), "PQChain protocol version 0"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.want, func(t *testing.T) {
			if got := testCase.version.String(); got != testCase.want {
				t.Fatalf("String() = %q, want %q", got, testCase.want)
			}
		})
	}
}
