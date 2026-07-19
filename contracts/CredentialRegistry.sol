// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title CredentialRegistry
/// @notice Stores, per issuing healthcare institution, the cryptographic
///         commitments described in Section 3.1 (Phase 1) and Section 3.4
///         (Step 1) of the zk-RBAC framework: the Merkle root of the
///         authorized role set (h_roleset) and the credential schema hash
///         (h_schema). This contract is intentionally minimal: it is only
///         called at institution onboarding or schema/role-set rotation,
///         never on the hot verification path, to keep its gas footprint
///         irrelevant to the Section 5 performance evaluation.
contract CredentialRegistry {
    address public owner;

    struct Institution {
        bool registered;
        bytes32 roleSetRoot;   // h_roleset (Merkle root, Section 3.3.2)
        bytes32 schemaHash;    // h_schema  (Eq. 3, Section 3.4 Step 1)
        uint256 lastUpdated;
    }

    mapping(address => Institution) public institutions;

    event InstitutionRegistered(address indexed institution);
    event RoleSetRootUpdated(address indexed institution, bytes32 newRoot);
    event SchemaRegistered(address indexed institution, bytes32 schemaHash);

    modifier onlyOwner() {
        require(msg.sender == owner, "CredentialRegistry: not owner");
        _;
    }

    modifier onlyRegisteredInstitution() {
        require(institutions[msg.sender].registered, "CredentialRegistry: not registered");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /// @notice Whitelists a new issuing institution (e.g. a hospital's
    ///         signing address). Restricted to the registry owner to
    ///         prevent an unauthorized party from posing as a root of trust.
    function registerInstitution(address institution) external onlyOwner {
        require(!institutions[institution].registered, "CredentialRegistry: already registered");
        institutions[institution].registered = true;
        emit InstitutionRegistered(institution);
    }

    /// @notice Publishes/updates the Merkle root of the institution's
    ///         authorized role set (Fig. 2). Called whenever roles are
    ///         added, removed, or reorganized.
    function updateRoleSetRoot(bytes32 newRoot) external onlyRegisteredInstitution {
        institutions[msg.sender].roleSetRoot = newRoot;
        institutions[msg.sender].lastUpdated = block.timestamp;
        emit RoleSetRootUpdated(msg.sender, newRoot);
    }

    /// @notice Registers the credential schema hash (Eq. 3) on-chain,
    ///         creating an immutable link between credential structure and
    ///         the verification circuit that assumes it.
    function registerSchema(bytes32 schemaHash) external onlyRegisteredInstitution {
        institutions[msg.sender].schemaHash = schemaHash;
        emit SchemaRegistered(msg.sender, schemaHash);
    }

    function getRoleSetRoot(address institution) external view returns (bytes32) {
        return institutions[institution].roleSetRoot;
    }

    function getSchemaHash(address institution) external view returns (bytes32) {
        return institutions[institution].schemaHash;
    }
}
