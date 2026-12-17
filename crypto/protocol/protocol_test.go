package protocol_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/pqchain/pqchain/crypto/hash"
	"github.com/pqchain/pqchain/crypto/protocol"
	"github.com/pqchain/pqchain/crypto/transaction"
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

// The first version of the protocol binds SHA3-256 and the first version of
// the transaction format.
func TestV1BindsSHA3_256AndTxFormatV1(t *testing.T) {
	algorithm, ok := protocol.V1.HashAlgorithm()
	if !ok {
		t.Fatal("HashAlgorithm() reports an unregistered version")
	}

	if algorithm != hash.AlgSHA3_256 {
		t.Fatalf(
			"HashAlgorithm() = 0x%02x, want 0x%02x",
			uint8(algorithm),
			uint8(hash.AlgSHA3_256),
		)
	}

	format, ok := protocol.V1.TxFormat()
	if !ok {
		t.Fatal("TxFormat() reports an unregistered version")
	}

	if format != protocol.TxFormatV1 {
		t.Fatalf("TxFormat() = %s, want %s", format, protocol.TxFormatV1)
	}

	gotAlgorithm, gotFormat, err := protocol.V1.Bindings()
	if err != nil {
		t.Fatalf("Bindings() error = %v, want no error", err)
	}

	if gotAlgorithm != hash.AlgSHA3_256 {
		t.Fatalf(
			"Bindings() algorithm = 0x%02x, want 0x%02x",
			uint8(gotAlgorithm),
			uint8(hash.AlgSHA3_256),
		)
	}

	if gotFormat != protocol.TxFormatV1 {
		t.Fatalf(
			"Bindings() format = %s, want %s",
			gotFormat,
			protocol.TxFormatV1,
		)
	}
}

// The second version of the protocol binds SHA3-384 and the first version of
// the transaction format.
func TestV2BindsSHA3_384AndTxFormatV1(t *testing.T) {
	algorithm, ok := protocol.V2.HashAlgorithm()
	if !ok {
		t.Fatal("HashAlgorithm() reports an unregistered version")
	}

	if algorithm != hash.AlgSHA3_384 {
		t.Fatalf(
			"HashAlgorithm() = 0x%02x, want 0x%02x",
			uint8(algorithm),
			uint8(hash.AlgSHA3_384),
		)
	}

	format, ok := protocol.V2.TxFormat()
	if !ok {
		t.Fatal("TxFormat() reports an unregistered version")
	}

	if format != protocol.TxFormatV1 {
		t.Fatalf("TxFormat() = %s, want %s", format, protocol.TxFormatV1)
	}

	gotAlgorithm, gotFormat, err := protocol.V2.Bindings()
	if err != nil {
		t.Fatalf("Bindings() error = %v, want no error", err)
	}

	if gotAlgorithm != hash.AlgSHA3_384 {
		t.Fatalf(
			"Bindings() algorithm = 0x%02x, want 0x%02x",
			uint8(gotAlgorithm),
			uint8(hash.AlgSHA3_384),
		)
	}

	if gotFormat != protocol.TxFormatV1 {
		t.Fatalf(
			"Bindings() format = %s, want %s",
			gotFormat,
			protocol.TxFormatV1,
		)
	}
}

// Every registered protocol version uses the first version of the transaction
// format. The second version of the protocol does not change the wire format
// of a transaction.
func TestEveryProtocolVersionUsesTheFirstTransactionFormat(t *testing.T) {
	for _, version := range protocol.Versions() {
		format, ok := version.TxFormat()
		if !ok {
			t.Fatalf("TxFormat() reports an unregistered version for %s", version)
		}

		if format != protocol.TxFormatV1 {
			t.Fatalf(
				"the version %s uses %s, want %s",
				version,
				format,
				protocol.TxFormatV1,
			)
		}

		if uint8(format) != 1 {
			t.Fatalf(
				"the version %s uses the transaction format %d, want 1",
				version,
				uint8(format),
			)
		}
	}
}

// The registered transaction format versions hold the identifier 1.
func TestTheTransactionFormatVersionIsOne(t *testing.T) {
	if uint8(protocol.TxFormatV1) != 1 {
		t.Fatalf(
			"the transaction format version is %d, want 1",
			uint8(protocol.TxFormatV1),
		)
	}

	formats := protocol.TxFormatVersions()
	if len(formats) != 1 {
		t.Fatalf(
			"the registry holds %d transaction formats, want 1",
			len(formats),
		)
	}

	if formats[0] != protocol.TxFormatV1 {
		t.Fatalf(
			"the first transaction format is %s, want %s",
			formats[0],
			protocol.TxFormatV1,
		)
	}
}

// A protocol version that is not registered holds no binding at all.
func TestUnknownProtocolVersionHasNoBinding(t *testing.T) {
	for _, version := range []protocol.ProtocolVersion{0, 3, 0x7f, 0xff} {
		t.Run(fmt.Sprintf("0x%02x", uint8(version)), func(t *testing.T) {
			if _, ok := version.HashAlgorithm(); ok {
				t.Fatal("HashAlgorithm() reports a registered version")
			}

			if _, ok := version.TxFormat(); ok {
				t.Fatal("TxFormat() reports a registered version")
			}

			_, _, err := version.Bindings()
			if !errors.Is(err, protocol.ErrUnsupportedProtocolVersion) {
				t.Fatalf(
					"Bindings() error = %v, want ErrUnsupportedProtocolVersion",
					err,
				)
			}
		})
	}
}

// An invalid protocol version is rejected by every entry point.
func TestInvalidProtocolVersionIsRejected(t *testing.T) {
	for _, id := range []uint8{0x00, 0x03, 0x7f, 0xfe, 0xff} {
		t.Run(fmt.Sprintf("0x%02x", id), func(t *testing.T) {
			version := protocol.ProtocolVersion(id)

			if version.Valid() {
				t.Fatal("Valid() = true, want false")
			}

			err := version.Validate(hash.AlgSHA3_256)
			if !errors.Is(err, protocol.ErrUnsupportedProtocolVersion) {
				t.Fatalf(
					"Validate() error = %v, want ErrUnsupportedProtocolVersion",
					err,
				)
			}

			err = version.ValidateTxFormat(protocol.TxFormatV1)
			if !errors.Is(err, protocol.ErrUnsupportedProtocolVersion) {
				t.Fatalf(
					"ValidateTxFormat() error = %v, want ErrUnsupportedProtocolVersion",
					err,
				)
			}
		})
	}
}

// An unregistered protocol version never falls back to the first version of
// the protocol.
func TestUnknownProtocolVersionDoesNotFallBackToV1(t *testing.T) {
	unknown := protocol.ProtocolVersion(0xfe)

	algorithm, format, err := unknown.Bindings()
	if err == nil {
		t.Fatal("Bindings() returned no error for an unregistered version")
	}

	if !errors.Is(err, protocol.ErrUnsupportedProtocolVersion) {
		t.Fatalf(
			"Bindings() error = %v, want ErrUnsupportedProtocolVersion",
			err,
		)
	}

	// The results of a failed call hold no meaning, the caller must read
	// the error. The test records that the package never reports the rules
	// of the first version for an unregistered version.
	if algorithm == hash.AlgSHA3_256 && format == protocol.TxFormatV1 {
		t.Fatal("the unregistered version reports the rules of the first version")
	}

	if err := unknown.Validate(hash.AlgSHA3_256); !errors.Is(
		err,
		protocol.ErrUnsupportedProtocolVersion,
	) {
		t.Fatalf(
			"Validate() error = %v, want ErrUnsupportedProtocolVersion",
			err,
		)
	}

	if err := unknown.ValidateTxFormat(protocol.TxFormatV1); !errors.Is(
		err,
		protocol.ErrUnsupportedProtocolVersion,
	) {
		t.Fatalf(
			"ValidateTxFormat() error = %v, want ErrUnsupportedProtocolVersion",
			err,
		)
	}
}

// The registry holds no duplicate and no conflicting mapping.
func TestTheBindingsAreUnique(t *testing.T) {
	seenAlgorithms := make(map[hash.Algorithm]protocol.ProtocolVersion)

	for _, version := range protocol.Versions() {
		algorithm, format, err := version.Bindings()
		if err != nil {
			t.Fatalf("Bindings() error = %v, want no error", err)
		}

		if previous, ok := seenAlgorithms[algorithm]; ok {
			t.Fatalf(
				"the algorithm %s belongs to the versions %s and %s",
				algorithm,
				previous,
				version,
			)
		}

		seenAlgorithms[algorithm] = version

		// The mapping of a version to its transaction format is single
		// valued. The two versions of the registry share the first
		// transaction format, a format is not owned by a version.
		if format != protocol.TxFormatV1 {
			t.Fatalf(
				"the version %s uses the transaction format %s, want %s",
				version,
				format,
				protocol.TxFormatV1,
			)
		}

		for _, other := range protocol.TxFormatVersions() {
			if other == format {
				continue
			}

			// The registry holds a single transaction format today, so
			// the loop body runs only after the registry grows.
			err := version.ValidateTxFormat(other)
			if !errors.Is(err, protocol.ErrTxFormatMismatch) {
				t.Fatalf(
					"ValidateTxFormat() error = %v, want ErrTxFormatMismatch",
					err,
				)
			}
		}
	}
}

// A repeated query of the binding returns the same rules.
func TestTheBindingOfAVersionIsSingleValued(t *testing.T) {
	for _, version := range protocol.Versions() {
		algorithm, format, err := version.Bindings()
		if err != nil {
			t.Fatalf("Bindings() error = %v, want no error", err)
		}

		for range 100 {
			gotAlgorithm, gotFormat, err := version.Bindings()
			if err != nil {
				t.Fatalf("Bindings() error = %v, want no error", err)
			}

			if gotAlgorithm != algorithm {
				t.Fatalf(
					"the algorithm is 0x%02x, want 0x%02x",
					uint8(gotAlgorithm),
					uint8(algorithm),
				)
			}

			if gotFormat != format {
				t.Fatalf(
					"the transaction format is %s, want %s",
					gotFormat,
					format,
				)
			}
		}
	}
}

// The zero value of the hash algorithm type is a registered algorithm. The
// SHA3-256 algorithm of the first generation of the chain holds the
// identifier 0.
func TestTheZeroHashAlgorithmIsAValidAlgorithm(t *testing.T) {
	zero := hash.Algorithm(0)

	if !zero.Valid() {
		t.Fatal("the zero value of the algorithm type is not a valid algorithm")
	}

	if zero != hash.AlgSHA3_256 {
		t.Fatalf(
			"the zero value is 0x%02x, want 0x%02x",
			uint8(zero),
			uint8(hash.AlgSHA3_256),
		)
	}

	if err := protocol.V1.Validate(zero); err != nil {
		t.Fatalf("Validate() error = %v, want no error", err)
	}

	algorithm, ok := protocol.V1.HashAlgorithm()
	if !ok {
		t.Fatal("HashAlgorithm() reports an unregistered version")
	}

	if algorithm != zero {
		t.Fatalf(
			"HashAlgorithm() = 0x%02x, want 0x%02x",
			uint8(algorithm),
			uint8(zero),
		)
	}

	if err := protocol.V2.Validate(zero); !errors.Is(
		err,
		protocol.ErrHashAlgorithmMismatch,
	) {
		t.Fatalf(
			"Validate() error = %v, want ErrHashAlgorithmMismatch",
			err,
		)
	}
}

// The SHA3-384 algorithm of the second generation of the chain is
// recognized.
func TestSHA3_384IsRecognized(t *testing.T) {
	if !hash.AlgSHA3_384.Valid() {
		t.Fatal("the SHA3-384 algorithm is not a valid algorithm")
	}

	if err := protocol.V2.Validate(hash.AlgSHA3_384); err != nil {
		t.Fatalf("Validate() error = %v, want no error", err)
	}

	algorithm, ok := protocol.V2.HashAlgorithm()
	if !ok {
		t.Fatal("HashAlgorithm() reports an unregistered version")
	}

	if algorithm != hash.AlgSHA3_384 {
		t.Fatalf(
			"HashAlgorithm() = 0x%02x, want 0x%02x",
			uint8(algorithm),
			uint8(hash.AlgSHA3_384),
		)
	}
}

// The transaction format version of the registry agrees with the number of
// the transaction package. The two packages keep the same numbering.
func TestTxFormatVersionAgreesWithTheTransactionPackage(t *testing.T) {
	if uint8(protocol.TxFormatV1) != transaction.TxFormatVersion {
		t.Fatalf(
			"the transaction format version is %d, want %d",
			uint8(protocol.TxFormatV1),
			transaction.TxFormatVersion,
		)
	}
}

// The protocol version and the transaction format version never look alike.
func TestTheProtocolVersionIsNotATransactionFormatVersion(t *testing.T) {
	// The second version of the protocol does not use the second
	// transaction format, the transaction format of the registry is the
	// first one.
	format, ok := protocol.V2.TxFormat()
	if !ok {
		t.Fatal("TxFormat() reports an unregistered version")
	}

	if format != protocol.TxFormatV1 {
		t.Fatalf(
			"V2 transaction format = %s, want %s",
			format,
			protocol.TxFormatV1,
		)
	}

	// The names of the two kinds of version never look alike.
	if protocol.TxFormatV1.String() == protocol.V1.String() {
		t.Fatalf(
			"the name of the transaction format is %q, the name of the "+
				"protocol version is %q",
			protocol.TxFormatV1.String(),
			protocol.V1.String(),
		)
	}

	if protocol.TxFormatV1.String() == protocol.V2.String() {
		t.Fatalf(
			"the name of the transaction format is %q, the name of the "+
				"protocol version is %q",
			protocol.TxFormatV1.String(),
			protocol.V2.String(),
		)
	}
}

// A transaction format version that is not registered is rejected.
func TestUnknownTxFormatVersionIsRejected(t *testing.T) {
	for _, id := range []uint8{0, 2, 0x7f, 0xff} {
		t.Run(fmt.Sprintf("0x%02x", id), func(t *testing.T) {
			format := protocol.TxFormatVersion(id)

			if format.Valid() {
				t.Fatal("Valid() = true, want false")
			}

			err := protocol.V1.ValidateTxFormat(format)
			if !errors.Is(err, protocol.ErrUnsupportedTxFormatVersion) {
				t.Fatalf(
					"ValidateTxFormat() error = %v, want ErrUnsupportedTxFormatVersion",
					err,
				)
			}

			if errors.Is(err, protocol.ErrTxFormatMismatch) {
				t.Fatal("the error is also a transaction format mismatch error")
			}
		})
	}
}

// A registered transaction format version is accepted by every registered
// protocol version of the registry.
func TestEveryRegisteredTxFormatIsAccepted(t *testing.T) {
	for _, format := range protocol.TxFormatVersions() {
		for _, version := range protocol.Versions() {
			if err := version.ValidateTxFormat(format); err != nil {
				t.Fatalf(
					"ValidateTxFormat() error = %v, want no error",
					err,
				)
			}
		}
	}
}

// The name of a transaction format version holds the name of the version.
func TestTxFormatVersionString(t *testing.T) {
	testCases := []struct {
		format protocol.TxFormatVersion
		want   string
	}{
		{protocol.TxFormatV1, "TxFormatV1"},
		{protocol.TxFormatVersion(0), "PQChain transaction format version 0"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.want, func(t *testing.T) {
			if got := testCase.format.String(); got != testCase.want {
				t.Fatalf("String() = %q, want %q", got, testCase.want)
			}
		})
	}
}

// The list of the transaction format versions is a copy.
func TestTxFormatVersionsIsACopy(t *testing.T) {
	formats := protocol.TxFormatVersions()
	formats[0] = protocol.TxFormatVersion(0xfe)

	again := protocol.TxFormatVersions()

	if again[0] != protocol.TxFormatV1 {
		t.Fatalf(
			"the first transaction format is %s, want %s",
			again[0],
			protocol.TxFormatV1,
		)
	}

	if len(again) != 1 {
		t.Fatalf(
			"the registry holds %d transaction formats, want 1",
			len(again),
		)
	}
}

// The failures of the registry hold different errors.
func TestTheTxFormatErrorsAreDistinct(t *testing.T) {
	if errors.Is(
		protocol.ErrUnsupportedTxFormatVersion,
		protocol.ErrTxFormatMismatch,
	) {
		t.Fatal("the unsupported format error and the mismatch error are " +
			"the same error")
	}

	if errors.Is(
		protocol.ErrUnsupportedTxFormatVersion,
		protocol.ErrUnsupportedProtocolVersion,
	) {
		t.Fatal("the unsupported format error and the unsupported version " +
			"error are the same error")
	}

	if errors.Is(
		protocol.ErrTxFormatMismatch,
		protocol.ErrUnsupportedProtocolVersion,
	) {
		t.Fatal("the mismatch error and the unsupported version error are " +
			"the same error")
	}
}
