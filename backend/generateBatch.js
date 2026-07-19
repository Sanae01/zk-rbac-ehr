// backend/generateBatch.js
const snarkjs = require("snarkjs");
const fs = require("fs");
const { generateWitness } = require("./generateWitness");

async function generateBatch(n, startNonce) {
  const proofs = [];
  for (let i = 0; i < n; i++) {
    const nonce = BigInt(startNonce + i);
    const witness = await generateWitness({
      roleValue: 42n, roleIndex: 0, resourceHash: 1234n, nonce,
    });
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(
      witness, "build/medical_auth_js/medical_auth.wasm", "build/circuit_final.zkey"
    );
    proofs.push({
      a: [proof.pi_a[0], proof.pi_a[1]],
      b: [[proof.pi_b[0][1], proof.pi_b[0][0]], [proof.pi_b[1][1], proof.pi_b[1][0]]],
      c: [proof.pi_c[0], proof.pi_c[1]],
      input: publicSignals,
      nonce: nonce.toString(),
    });
    console.log(`proof ${i + 1}/${n} generated`);
  }
  fs.writeFileSync(`results/batch_${n}.json`, JSON.stringify(proofs, null, 2));
  console.log(`Saved to results/batch_${n}.json — paste this array directly into Remix.`);
}

const n = parseInt(process.argv[2] || "5");
const startNonce = parseInt(process.argv[3] || "100");
generateBatch(n, startNonce);