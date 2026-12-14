package blockexecution

import "errors"

var (
	// ErrNilExecutor indicates that a nil block executor was used.
	ErrNilExecutor = errors.New("nil PQChain block executor")

	// ErrNilBlockStore indicates that a nil state block store was used.
	ErrNilBlockStore = errors.New("nil PQChain state block store")

	// ErrNilValidator indicates that a nil transaction policy validator was
	// used.
	ErrNilValidator = errors.New("nil PQChain transaction policy validator")

	// ErrNilSnapshot indicates that a nil state snapshot was used.
	ErrNilSnapshot = errors.New("nil PQChain state snapshot")

	// ErrSnapshotRead indicates that the state of the chain could not be
	// read from the snapshot.
	ErrSnapshotRead = errors.New("PQChain state snapshot read error")

	// ErrNilOverlay indicates that a nil block overlay was used.
	ErrNilOverlay = errors.New("nil PQChain block overlay")
)
