package txexecution

import "errors"

var (
	// ErrNilExecutor indicates that a nil executor was used.
	ErrNilExecutor = errors.New("nil PQChain transaction executor")

	// ErrNilStore indicates that a nil state store was used.
	ErrNilStore = errors.New("nil PQChain state store")

	// ErrNilValidator indicates that a nil transaction policy validator was
	// used.
	ErrNilValidator = errors.New("nil PQChain transaction policy validator")

	// ErrNilSnapshot indicates that a nil state snapshot was used.
	ErrNilSnapshot = errors.New("nil PQChain state snapshot")

	// ErrSnapshotRead indicates that the state of the chain could not be
	// read from the snapshot.
	ErrSnapshotRead = errors.New("PQChain state snapshot read error")

	// ErrRecipientBalanceOverflow indicates that the balance of the
	// recipient of a transaction does not fit in an unsigned integer.
	ErrRecipientBalanceOverflow = errors.New("PQChain recipient balance overflow")
)
