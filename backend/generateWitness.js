// backend/generateWitness.js  (CORRIGÉ)
// Bug corrigé : la clé de "possession" du médecin (Kpriv_req / Kpub_req)
// est maintenant calculée par multiplication scalaire directe sur
// Baby Jubjub (babyJub.mulPointEscalar), exactement comme le fait le
// circuit via EscalarMulFix — au lieu de eddsa.prv2pub(), qui applique un
// hachage + "pruning" propre au schéma EdDSA et ne correspond PAS à ce
// que le circuit recalcule. Seule la clé de SIGNATURE de l'hôpital
// (utilisée pour signer le hash du credential) continue d'utiliser
// eddsa.prv2pub(), ce qui est correct car le circuit vérifie cette
// signature via EdDSAPoseidonVerifier (qui, lui, s'attend bien à une clé
// dérivée via prv2pub).

const circomlibjs = require("circomlibjs");
const crypto = require("crypto");

async function buildMerkleTree(poseidon, leaves, levels) {
  const F = poseidon.F;
  let currentLevel = leaves.map((l) => F.e(l));
  while (currentLevel.length < 2 ** levels) currentLevel.push(F.e(0));

  const tree = [currentLevel];
  for (let l = 0; l < levels; l++) {
    const next = [];
    for (let i = 0; i < tree[l].length; i += 2) {
      next.push(F.e(poseidon([tree[l][i], tree[l][i + 1]])));
    }
    tree.push(next);
  }
  return tree;
}

function getMerklePath(tree, index, levels) {
  const pathElements = [];
  const pathIndices = [];
  let idx = index;
  for (let l = 0; l < levels; l++) {
    const isRight = idx % 2;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    pathElements.push(tree[l][siblingIdx]);
    pathIndices.push(isRight);
    idx = Math.floor(idx / 2);
  }
  return { pathElements, pathIndices };
}

/// Random scalar strictly smaller than 2^248, safely within the 253-bit
/// range expected by EscalarMulFix(253, BASE8) in the circuit.
function randomScalar() {
  return BigInt("0x" + crypto.randomBytes(31).toString("hex"));
}

async function generateWitness({ roleValue, roleIndex, roleLeavesCount = 16, levels = 4, resourceHash, nonce }) {
  const eddsa = await circomlibjs.buildEddsa();
  const poseidon = await circomlibjs.buildPoseidon();
  const babyJub = await circomlibjs.buildBabyjub();
  const F = poseidon.F;
  const FB = babyJub.F;

  // ---------------------------------------------------------------
  // Physician key-ownership pair: DIRECT scalar multiplication on
  // Baby Jubjub's Base8 generator, matching EscalarMulFix(253, BASE8)
  // in the circuit exactly.
  // ---------------------------------------------------------------
  const privKeyScalar = randomScalar();
  const pubKeyPoint = babyJub.mulPointEscalar(babyJub.Base8, privKeyScalar);
  const pubKeyAx = FB.toObject(pubKeyPoint[0]);
  const pubKeyAy = FB.toObject(pubKeyPoint[1]);

  // --- build role Merkle tree (roleLeavesCount leaves) ---
  const roleLeavesRaw = Array.from({ length: roleLeavesCount }, (_, i) =>
    i === roleIndex ? roleValue : BigInt(1000 + i)
  );
  const leafHashes = roleLeavesRaw.map((r) => F.toObject(poseidon([r])));
  const tree = await buildMerkleTree(poseidon, leafHashes, levels);
  const hRoleset = F.toObject(tree[levels][0]);
  const { pathElements, pathIndices } = getMerklePath(
    tree.map((lvl) => lvl.map((x) => F.toObject(x))),
    roleIndex,
    levels
  );

  // --- credential hash bound to role + physician public key ---
  const credentialHash = F.toObject(
    poseidon([roleValue, pubKeyAx, pubKeyAy])
  );

  // ---------------------------------------------------------------
  // Issuer's EdDSA signing key: THIS one correctly uses eddsa.prv2pub /
  // signPoseidon, because the circuit verifies it with
  // EdDSAPoseidonVerifier, which expects keys derived that way.
  // ---------------------------------------------------------------
  const issuerPrivKey = eddsa.pruneBuffer(crypto.randomBytes(32));
  const issuerPubKey = eddsa.prv2pub(issuerPrivKey);
  const signature = eddsa.signPoseidon(issuerPrivKey, F.e(credentialHash));

  return {
    // public inputs
    hRoleset: hRoleset.toString(),
    issuerPubKeyAx: F.toObject(issuerPubKey[0]).toString(),
    issuerPubKeyAy: F.toObject(issuerPubKey[1]).toString(),
    resourceHash: resourceHash.toString(),
    nonce: nonce.toString(),
    // private witness
    role: roleValue.toString(),
    credentialHash: credentialHash.toString(),
    sigR8x: F.toObject(signature.R8[0]).toString(),
    sigR8y: F.toObject(signature.R8[1]).toString(),
    sigS: signature.S.toString(),
    pathElements: pathElements.map((x) => x.toString()),
    pathIndices: pathIndices.map((x) => x.toString()),
    privKey: privKeyScalar.toString(),
    pubKeyAx: pubKeyAx.toString(),
    pubKeyAy: pubKeyAy.toString(),
  };
}

module.exports = { generateWitness };