// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IGroth16Verifier} from "./Groth16Verifier.sol";

/// @title MedicalRBAC
/// @notice On-chain orchestration contract for the zk-RBAC framework
///         (Section 3.4, Step 3 / Fig. 3). Coordinates the Groth16
///         verification module, the anti-replay module, and the event
///         logger described in the paper, and exposes single-proof and
///         batch verification entry points used in Section 5.
contract MedicalRBAC {
    // ---------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------

    address public owner;
    bool public paused;
    IGroth16Verifier public verifier;

    /// @dev Anti-replay module (Section 3.4, module 2): hash of every
    ///      proof that has already been accepted.
    mapping(bytes32 => bool) public usedProofs;

    // ---------------------------------------------------------------
    // Events (Section 3.4, module 6 — Event Logger)
    // ---------------------------------------------------------------

    event ProofVerified(bytes32 indexed proofHash, address indexed submitter, uint256 timestamp);
    event ProofRejected(bytes32 indexed proofHash, address indexed submitter, string reason);
    event KeyUpdated(address indexed newVerifier, uint256 timestamp);

    /// @dev Emitted only by the *_Debug variants, used exclusively to
    ///      produce the gas breakdown of Table 12 / Fig. 6. Never called
    ///      from the production verification path.
    event GasCheckpoint(string label, uint256 gasUsed);

    // ---------------------------------------------------------------
    // Modifiers
    // ---------------------------------------------------------------

    modifier onlyOwner() {
        require(msg.sender == owner, "MedicalRBAC: not owner");
        _;
    }

    modifier whenNotPaused() {
        require(!paused, "MedicalRBAC: paused");
        _;
    }

    constructor(address verifierAddress) {
        owner = msg.sender;
        verifier = IGroth16Verifier(verifierAddress);
    }

    // ---------------------------------------------------------------
    // Proof data structure (used by the batch entry point)
    // ---------------------------------------------------------------

    struct ProofData {
        uint256[2] a;
        uint256[2][2] b;
        uint256[2] c;
        uint256[] input;   // public inputs: [h_cred, h_roleset, resourceHash, nonce, ...]
        uint256 nonce;
    }

    // ---------------------------------------------------------------
    // 3.4 Module 1+2+6 — Single proof verification (production path)
    // ---------------------------------------------------------------

    /// @notice Verifies a single medical authorization proof pi and, if
    ///         valid, marks it as used and emits ProofVerified.
    /// @dev This is the function measured in Table 9 (baseline gas cost)
    ///      and decomposed by module in Table 12 (via the _Debug variant).
    function verifyMedicalProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[] calldata input,
        uint256 nonce
    ) external whenNotPaused returns (bool) {
        bytes32 proofHash = keccak256(abi.encode(a, b, c, nonce));

        require(!usedProofs[proofHash], "MedicalRBAC: proof already used");

        bool valid = verifier.verifyProof(a, b, c, input);
        if (!valid) {
            emit ProofRejected(proofHash, msg.sender, "invalid proof");
            return false;
        }

        usedProofs[proofHash] = true;
        emit ProofVerified(proofHash, msg.sender, block.timestamp);
        return true;
    }

    /// @notice Identical logic to verifyMedicalProof, but instrumented
    ///         with gasleft() checkpoints around each module. Used ONLY
    ///         to produce the Table 12 / Fig. 6 gas breakdown — do not
    ///         deploy this variant in a production setting, since the
    ///         extra SLOAD/emit operations slightly inflate total cost
    ///         relative to the lean production path measured in Table 9.
    function verifyMedicalProofDebug(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[] calldata input,
        uint256 nonce
    ) external whenNotPaused returns (bool) {
        uint256 g0 = gasleft();
        bytes32 proofHash = keccak256(abi.encode(a, b, c, nonce));
        require(!usedProofs[proofHash], "MedicalRBAC: proof already used");
        emit GasCheckpoint("antiReplayCheck", g0 - gasleft());

        uint256 g1 = gasleft();
        bool valid = verifier.verifyProof(a, b, c, input);
        emit GasCheckpoint("groth16Verification", g1 - gasleft());
        require(valid, "MedicalRBAC: invalid proof");

        uint256 g2 = gasleft();
        usedProofs[proofHash] = true;
        emit GasCheckpoint("antiReplayWrite", g2 - gasleft());

        uint256 g3 = gasleft();
        emit ProofVerified(proofHash, msg.sender, block.timestamp);
        emit GasCheckpoint("eventEmission", g3 - gasleft());

        return true;
    }

    // ---------------------------------------------------------------
    // 3.4 Module 3 — Batch Verification Engine
    // ---------------------------------------------------------------

    /// @notice Verifies N proofs within a single transaction (Table 10 /
    ///         Fig. 4). Fixed per-transaction overhead (base tx cost,
    ///         calldata dispatch) is paid once regardless of N, which is
    ///         the source of the amortization measured in Section 5.2.
    function verifyMedicalProofsBatch(ProofData[] calldata proofs)
        external
        whenNotPaused
        returns (bool[] memory results)
    {
        results = new bool[](proofs.length);

        for (uint256 i = 0; i < proofs.length; i++) {
            ProofData calldata p = proofs[i];
            bytes32 proofHash = keccak256(abi.encode(p.a, p.b, p.c, p.nonce));

            if (usedProofs[proofHash]) {
                emit ProofRejected(proofHash, msg.sender, "replay");
                results[i] = false;
                continue;
            }

            bool valid = verifier.verifyProof(p.a, p.b, p.c, p.input);
            if (valid) {
                usedProofs[proofHash] = true;
                emit ProofVerified(proofHash, msg.sender, block.timestamp);
                results[i] = true;
            } else {
                emit ProofRejected(proofHash, msg.sender, "invalid");
                results[i] = false;
            }
        }
    }

    // ---------------------------------------------------------------
    // 3.4 Module 4 — Access Control / Module 5 — Verifying Key Registry
    // ---------------------------------------------------------------

    function updateVerifier(address newVerifier) external onlyOwner {
        verifier = IGroth16Verifier(newVerifier);
        emit KeyUpdated(newVerifier, block.timestamp);
    }

    function pause() external onlyOwner {
        paused = true;
    }

    function unpause() external onlyOwner {
        paused = false;
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "MedicalRBAC: zero address");
        owner = newOwner;
    }
}
