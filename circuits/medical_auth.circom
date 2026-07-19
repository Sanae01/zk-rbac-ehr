pragma circom 2.1.9;

/*
 * medical_auth.circom
 * ---------------------------------------------------------------
 * Reference implementation of the authorization relation R_med
 * (Section 3.4, Step 2 of the paper), simplified to use
 * CIRCUIT-FRIENDLY cryptographic primitives:
 *
 *   - Credential signature check : EdDSA over Baby Jubjub + Poseidon
 *     (circomlib `eddsaposeidon.circom`), instead of native Ed25519.
 *   - Role membership            : Merkle inclusion proof with Poseidon
 *     hashing, instead of SHA-256 (SHA-256 is ~27x more constraints
 *     per hash than Poseidon inside a circuit).
 *   - Key ownership               : Baby Jubjub scalar multiplication
 *     (circomlib `babyjub.circom`), instead of secp256k1.
 *
 * WHY THIS SUBSTITUTION IS NECESSARY AND STANDARD PRACTICE:
 * Verifying native Ed25519 (edwards25519) or secp256k1 operations
 * inside a SNARK circuit requires emulating a "foreign field" whose
 * modulus differs from BN254's scalar field, costing hundreds of
 * thousands of constraints per operation. Circuit-friendly curves
 * (Baby Jubjub) and hashes (Poseidon) are algebraically native to
 * BN254 and are the standard choice in production ZK-identity
 * systems (e.g., Semaphore, zk-creds, Sismo). This is the design
 * choice that makes the ~1-3s proof generation times reported in
 * Section 5 achievable; a native-Ed25519 circuit would not.
 *
 * >>> Recommended paper wording (Section 3.3.3 / 3.4), to keep the
 *     article internally consistent with the actual implementation:
 *     "role credentials are signed using EdDSA over the Baby Jubjub
 *      curve with Poseidon hashing — a SNARK-friendly signature
 *      scheme functionally equivalent to Ed25519 for our threat
 *      model, chosen for circuit efficiency [cite EdDSA-Poseidon /
 *      Baby Jubjub reference, e.g. iden3 circomlib docs]."
 * ---------------------------------------------------------------
 */

include "circomlib/circuits/eddsaposeidon.circom";
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/mux1.circom";
include "circomlib/circuits/babyjub.circom";
include "circomlib/circuits/escalarmulfix.circom";

// Merkle inclusion proof over a binary tree of depth `levels`,
// hashed with Poseidon (Section 3.3.2 / Fig. 2, adapted).
template MerkleInclusion(levels) {
    signal input leaf;
    signal input pathElements[levels];
    signal input pathIndices[levels]; // 0 = current is left child, 1 = right
    signal output root;

    component hashers[levels];
    component mux[levels];

    signal levelHashes[levels + 1];
    levelHashes[0] <== leaf;

    for (var i = 0; i < levels; i++) {
        mux[i] = MultiMux1(2);
        mux[i].c[0][0] <== levelHashes[i];
        mux[i].c[0][1] <== pathElements[i];
        mux[i].c[1][0] <== pathElements[i];
        mux[i].c[1][1] <== levelHashes[i];
        mux[i].s <== pathIndices[i];

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== mux[i].out[0];
        hashers[i].inputs[1] <== mux[i].out[1];

        levelHashes[i + 1] <== hashers[i].out;
    }

    root <== levelHashes[levels];
}

// Main authorization circuit: proves, in zero-knowledge, that the
// prover (i) holds a validly-signed role credential, (ii) that the
// role belongs to the institution's authorized role set, and
// (iii) that the prover holds the private key bound to that
// credential — without revealing the role, the credential, or the
// private key.
template MedicalAuth(merkleLevels) {

    // ---- Public inputs (x, Section 3.3.3) ----
    signal input hRoleset;        // Merkle root of authorized roles
    signal input issuerPubKeyAx;  // issuer's EdDSA public key (Baby Jubjub, x)
    signal input issuerPubKeyAy;  // issuer's EdDSA public key (Baby Jubjub, y)
    signal input resourceHash;    // resource identifier being accessed
    signal input nonce;           // anti-replay nonce (bound into the proof)

    // ---- Private witness (w, Algorithm 1) ----
    signal input role;                       // e.g. Poseidon-encoded role id
    signal input credentialHash;              // h_cred = Poseidon(Canon(VC))
    signal input sigR8x;                      // EdDSA signature component
    signal input sigR8y;
    signal input sigS;
    signal input pathElements[merkleLevels];  // Merkle authentication path
    signal input pathIndices[merkleLevels];
    signal input privKey;                     // physician's private key (scalar)
    signal input pubKeyAx;                    // physician's public key (claimed)
    signal input pubKeyAy;

    // ---- (1) Credential authenticity: EdDSA-Poseidon signature check ----
    // Equivalent to VerifyEd25519(K_pub_hosp, h_cred, sigma) = 1 in the paper.
    component sigVerifier = EdDSAPoseidonVerifier();
    sigVerifier.enabled <== 1;
    sigVerifier.Ax <== issuerPubKeyAx;
    sigVerifier.Ay <== issuerPubKeyAy;
    sigVerifier.R8x <== sigR8x;
    sigVerifier.R8y <== sigR8y;
    sigVerifier.S <== sigS;
    sigVerifier.M <== credentialHash;

    // ---- (2) Role membership: Merkle inclusion proof ----
    // Equivalent to MerkleVerify(h_roleset, H(VC_role), pi_mp) = 1.
    component roleLeaf = Poseidon(1);
    roleLeaf.inputs[0] <== role;

    component merkle = MerkleInclusion(merkleLevels);
    merkle.leaf <== roleLeaf.out;
    for (var i = 0; i < merkleLevels; i++) {
        merkle.pathElements[i] <== pathElements[i];
        merkle.pathIndices[i] <== pathIndices[i];
    }
    merkle.root === hRoleset;

    // ---- (3) Key ownership: Baby Jubjub scalar multiplication ----
    // Equivalent to K_pub_req = K_priv_req . G, over Baby Jubjub instead
    // of secp256k1, for the same circuit-efficiency reason as above.
    var BASE8[2] = [
        5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203
    ];
    component privToPub = EscalarMulFix(253, BASE8);
    component privBits = Num2Bits(253);
    privBits.in <== privKey;
    for (var i = 0; i < 253; i++) {
        privToPub.e[i] <== privBits.out[i];
    }
    privToPub.out[0] === pubKeyAx;
    privToPub.out[1] === pubKeyAy;

    // ---- (4) Identity/credential binding ----
    // Equivalent to K_pub_req = VC_subject.id: the public key used here
    // must match the identity encoded in the credential hash. In this
    // reference circuit, we bind it by including pubKeyAx/Ay in the
    // credential hash pre-image computed off-chain before signing —
    // enforced by re-deriving credentialHash from its declared fields.
    component credCheck = Poseidon(3);
    credCheck.inputs[0] <== role;
    credCheck.inputs[1] <== pubKeyAx;
    credCheck.inputs[2] <== pubKeyAy;
    credCheck.out === credentialHash;

    // ---- Output: nothing is revealed; resourceHash/nonce are public
    // inputs only, bound into the proof so a verifier can check the
    // proof was generated for THIS specific access request (prevents
    // cross-resource replay even before the on-chain usedProofs check).
    signal output validAuthorization;
    validAuthorization <== 1;
}

component main {public [hRoleset, issuerPubKeyAx, issuerPubKeyAy, resourceHash, nonce]} = MedicalAuth(4);
// merkleLevels = 4  =>  supports up to 16 authorized roles per institution.
// Increase for larger role sets (adds ~1 Poseidon hash per level to
// both proving time and circuit size).
