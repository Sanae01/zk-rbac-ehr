const snarkjs = require("snarkjs");
const { generateWitness } = require("./generateWitness");

(async () => {
  const witness = await generateWitness({
    roleValue: 42n, roleIndex: 0, resourceHash: 1234n, nonce: 1n,
  });
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    witness, "build/medical_auth_js/medical_auth.wasm", "build/circuit_final.zkey"
  );
  const vKey = require("../build/verification_key.json");
  const ok = await snarkjs.groth16.verify(vKey, publicSignals, proof);
  console.log("Proof valid:", ok);
  console.log(JSON.stringify({ proof, publicSignals }, null, 2));
})();