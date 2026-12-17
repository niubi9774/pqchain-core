# PQChain

### A Research-Stage Post-Quantum Blockchain Project

PQChain is an experimental blockchain project exploring the integration of post-quantum cryptography into a modular blockchain architecture.

The project focuses on ML-DSA-based digital signatures, secure cryptographic key management, transaction validation and execution, and the development of a Byzantine fault-tolerant consensus architecture.

PQChain aims to investigate how post-quantum cryptographic primitives can be integrated into the core components of a blockchain system, while maintaining modularity, verifiability, and a foundation for future development.

**Project Status:** Research and active development. The project is not yet intended for production deployment.
## Core Technologies

PQChain is developed in Go and focuses on the following core technologies:

- **Post-Quantum Digital Signatures:** Integration of ML-DSA-65 for transaction signing and signature verification.
- **Cryptographic Key Management:** Secure key generation, storage, recovery, backup, and restoration.
- **Transaction Processing:** Structured transaction encoding, signature verification, validation, and execution.
- **Modular Architecture:** Separation of cryptographic primitives, wallet management, transaction processing, state management, and execution components.
- **Consensus Research:** Development of a Byzantine fault-tolerant consensus architecture for future blockchain network integration.
## Architecture

PQChain follows a modular architecture designed to separate cryptographic operations, transaction processing, state management, and blockchain execution.

The current codebase is organized around the following components:

- **Cryptography Layer:** Provides post-quantum digital signature operations and cryptographic primitives.
- **Wallet and Key Management Layer:** Handles account-related key management, secure key storage, backup, and recovery.
- **Transaction Layer:** Defines transaction structures, encoding, signing, and transaction identification.
- **Validation Layer:** Performs transaction validation and policy checks.
- **Execution Layer:** Processes transactions against blockchain state and supports block-level execution.
- **State Layer:** Provides the state storage interface and an in-memory implementation for development and testing.

The architecture is under active development. Network communication, persistent state storage, block data structures, and complete consensus integration remain part of the planned development work.
## Project Status

PQChain is currently in the research and active development stage.

### Implemented

- ML-DSA-65 digital signatures and signature verification.
- Cryptographic wallet and key management.
- Encrypted keystore with backup and recovery support.
- Transaction encoding, signing, identification, and validation.
- Transaction execution and block-level execution framework.
- In-memory state storage and state access interfaces.

### In Progress

- Core blockchain data structures and block processing design.
- State commitment and persistence architecture.
- Integration of blockchain components into a complete execution pipeline.

### Planned

- Complete Byzantine fault-tolerant consensus implementation.
- Peer-to-peer networking and validator communication.
- Mempool and transaction dissemination.
- Genesis configuration and chain initialization.
- Persistent state storage and full node operation.

This status reflects the current development scope and does not imply production readiness or completion of a security audit.
