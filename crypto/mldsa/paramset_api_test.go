package mldsa

import (
	stdmldsa "crypto/mldsa"
	"errors"
	"testing"
)

// TestParameterSetValid checks that only the registered parameter set is
// valid and that every unregistered value fails closed.
func TestParameterSetValid(t *testing.T) {
	tests := []struct {
		name         string
		parameterSet ParameterSet
		want         bool
	}{
		{
			name:         "ML-DSA-65 is registered",
			parameterSet: ParameterSetMLDSA65,
			want:         true,
		},
		{
			name:         "the zero value is not registered",
			parameterSet: ParameterSetUnknown,
			want:         false,
		},
		{
			name:         "an unregistered value above ML-DSA-65 is not registered",
			parameterSet: ParameterSetMLDSA65 + 1,
			want:         false,
		},
		{
			name:         "an unregistered value far above ML-DSA-65 is not registered",
			parameterSet: ParameterSet(0x7f),
			want:         false,
		},
		{
			name:         "the largest value of the type is not registered",
			parameterSet: ParameterSet(0xff),
			want:         false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.parameterSet.Valid(); got != test.want {
				t.Fatalf(
					"Valid() = %t, want %t",
					got,
					test.want,
				)
			}
		})
	}
}

// TestParameterSetString checks that a registered parameter set returns its
// canonical name and that every unregistered value returns a name that is
// not the name of an algorithm.
func TestParameterSetString(t *testing.T) {
	tests := []struct {
		name         string
		parameterSet ParameterSet
		want         string
	}{
		{
			name:         "ML-DSA-65 returns its canonical name",
			parameterSet: ParameterSetMLDSA65,
			want:         "ml-dsa-65",
		},
		{
			name:         "the zero value returns the invalid name",
			parameterSet: ParameterSetUnknown,
			want:         "unknown",
		},
		{
			name:         "an unregistered value returns the invalid name",
			parameterSet: ParameterSetMLDSA65 + 1,
			want:         "unknown",
		},
		{
			name:         "the largest value of the type returns the invalid name",
			parameterSet: ParameterSet(0xff),
			want:         "unknown",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.parameterSet.String(); got != test.want {
				t.Fatalf(
					"String() = %q, want %q",
					got,
					test.want,
				)
			}
		})
	}
}

// TestParameterSetFromStringAcceptsCanonicalName checks that the canonical
// name of the registered parameter set is parsed.
func TestParameterSetFromStringAcceptsCanonicalName(t *testing.T) {
	got, err := ParameterSetFromString("ml-dsa-65")
	if err != nil {
		t.Fatalf("parsing the canonical name failed: %v", err)
	}

	if got != ParameterSetMLDSA65 {
		t.Fatalf(
			"the parsed parameter set is 0x%02x, want 0x%02x",
			uint8(got),
			uint8(ParameterSetMLDSA65),
		)
	}

	if !got.Valid() {
		t.Fatal("the parsed parameter set is not valid")
	}
}

// TestParameterSetFromStringRejectsUnknownNames checks that only the exact
// canonical name is accepted and that every other input fails closed with
// an error that reports ErrUnknownParameterSet.
func TestParameterSetFromStringRejectsUnknownNames(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{
			name:  "the uppercase spelling of the name",
			input: "ML-DSA-65",
		},
		{
			name:  "the mixed case spelling of the name",
			input: "ML-Dsa-65",
		},
		{
			name:  "the name with a leading space",
			input: " ml-dsa-65",
		},
		{
			name:  "the name with a trailing space",
			input: "ml-dsa-65 ",
		},
		{
			name:  "the name with a leading and a trailing space",
			input: "  ml-dsa-65  ",
		},
		{
			name:  "the empty string",
			input: "",
		},
		{
			name:  "an unregistered parameter set",
			input: "ml-dsa-44",
		},
		{
			name:  "another unregistered parameter set",
			input: "ml-dsa-87",
		},
		{
			name:  "the invalid name of an unregistered parameter set",
			input: "unknown",
		},
		{
			name:  "an arbitrary name",
			input: "sha3-256",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParameterSetFromString(test.input)
			if err == nil {
				t.Fatalf(
					"parsing %q succeeded, want an error",
					test.input,
				)
			}

			if got != ParameterSetUnknown {
				t.Fatalf(
					"the parsed parameter set is 0x%02x, want 0x%02x",
					uint8(got),
					uint8(ParameterSetUnknown),
				)
			}

			if !errors.Is(err, ErrUnknownParameterSet) {
				t.Fatalf(
					"the error %q does not report ErrUnknownParameterSet",
					err,
				)
			}
		})
	}
}

// TestParameterSetOfStandardLibraryParameters checks that the closed
// mapping from the standard library parameter sets to the PQChain identity
// registers ML-DSA-65 only and that every other parameter set fails closed.
func TestParameterSetOfStandardLibraryParameters(t *testing.T) {
	tests := []struct {
		name      string
		params    stdmldsa.Parameters
		want      ParameterSet
		wantValid bool
	}{
		{
			name:      "ML-DSA-65 is registered",
			params:    stdmldsa.MLDSA65(),
			want:      ParameterSetMLDSA65,
			wantValid: true,
		},
		{
			name:      "ML-DSA-44 is not registered",
			params:    stdmldsa.MLDSA44(),
			want:      ParameterSetUnknown,
			wantValid: false,
		},
		{
			name:      "ML-DSA-87 is not registered",
			params:    stdmldsa.MLDSA87(),
			want:      ParameterSetUnknown,
			wantValid: false,
		},
		{
			name:      "the zero value of the type is not registered",
			params:    stdmldsa.Parameters{},
			want:      ParameterSetUnknown,
			wantValid: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := parameterSetOf(test.params)
			if got != test.want {
				t.Fatalf(
					"the mapped parameter set is 0x%02x, want 0x%02x",
					uint8(got),
					uint8(test.want),
				)
			}

			if got.Valid() != test.wantValid {
				t.Fatalf(
					"the mapped parameter set is valid = %t, want %t",
					got.Valid(),
					test.wantValid,
				)
			}
		})
	}
}

// TestParameterSetOfIsClosed checks that the mapping of the standard
// library parameter sets is stable and that it registers ML-DSA-65 only.
func TestParameterSetOfIsClosed(t *testing.T) {
	if parameterSetOf(stdmldsa.MLDSA65()) != ParameterSetMLDSA65 {
		t.Fatal("the ML-DSA-65 parameter set does not map to ParameterSetMLDSA65")
	}

	if parameterSetOf(stdmldsa.MLDSA65()) != parameterSetOf(stdmldsa.MLDSA65()) {
		t.Fatal("the mapping of the ML-DSA-65 parameter set is not stable")
	}

	if parameterSetOf(stdmldsa.MLDSA44()) != ParameterSetUnknown {
		t.Fatal("the ML-DSA-44 parameter set does not map to ParameterSetUnknown")
	}

	if parameterSetOf(stdmldsa.MLDSA87()) != ParameterSetUnknown {
		t.Fatal("the ML-DSA-87 parameter set does not map to ParameterSetUnknown")
	}
}
