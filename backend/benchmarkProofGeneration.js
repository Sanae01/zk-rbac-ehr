// backend/benchmarkProofGeneration.js
//
// Benchmarks witness generation and Groth16 proof generation time.
// Run from the project root with:
//   node backend/benchmarkProofGeneration.js
//
// Requires: snarkjs, and build/medical_auth_js/medical_auth.wasm +
// build/circuit_final.zkey to already exist (Part 1.3 of your pipeline).

const snarkjs = require("snarkjs");
const fs = require("fs");
const path = require("path");
const { performance } = require("perf_hooks");
const { generateWitness } = require("./generateWitness"); // your existing helper

const WASM_PATH = path.join(__dirname, "..", "build", "medical_auth_js", "medical_auth.wasm");
const ZKEY_PATH = path.join(__dirname, "..", "build", "circuit_final.zkey");
const RESULTS_DIR = path.join(__dirname, "..", "results");

if (!fs.existsSync(RESULTS_DIR)) fs.mkdirSync(RESULTS_DIR, { recursive: true });

// ---- config: adjust repetition counts if you need faster/slower runs ----
const N_WITNESS = 20;   // repetitions for witness-only timing
const N_SINGLE  = 20;   // repetitions for single full proof (witness+proof)
const N_BATCH5  = 10;   // repetitions of "generate 5 proofs in a row"
const N_BATCH20 = 5;    // repetitions of "generate 20 proofs in a row"

// ---- helpers ----
function mean(arr) {
  return arr.reduce((a, b) => a + b, 0) / arr.length;
}
function stdDev(arr) {
  const m = mean(arr);
  const variance = arr.reduce((a, b) => a + (b - m) ** 2, 0) / (arr.length - 1);
  return Math.sqrt(variance);
}
function summarize(arr, unit = "ms") {
  return {
    n: arr.length,
    mean: Number(mean(arr).toFixed(3)),
    std: Number(stdDev(arr).toFixed(3)),
    min: Number(Math.min(...arr).toFixed(3)),
    max: Number(Math.max(...arr).toFixed(3)),
    unit,
    raw_ms: arr.map((v) => Number(v.toFixed(3))),
  };
}

// Produces a fresh witness input each call so timings reflect realistic,
// non-cached executions (varying nonce, as in your batch generation script).
function makeInput(nonce) {
  return { roleValue: 42n, roleIndex: 0, resourceHash: 1234n, nonce: BigInt(nonce) };
}

// ---------------------------------------------------------------
// 1) Witness generation only (snarkjs.wtns.calculate)
// ---------------------------------------------------------------
async function benchmarkWitnessOnly() {
  console.log(`\n[1/4] Benchmarking witness generation (${N_WITNESS} runs)...`);
  const times = [];
  for (let i = 0; i < N_WITNESS; i++) {
    const input = await generateWitness(makeInput(1000 + i)); // build the circuit input object
    const tmpWtns = path.join(RESULTS_DIR, "tmp_witness.wtns");

    const t0 = performance.now();
    await snarkjs.wtns.calculate(input, WASM_PATH, tmpWtns);
    const t1 = performance.now();

    times.push(t1 - t0);
    console.log(`  run ${i + 1}/${N_WITNESS}: ${(t1 - t0).toFixed(2)} ms`);
  }
  return summarize(times);
}

// ---------------------------------------------------------------
// 2) Single full proof generation (witness + proving, end-to-end)
// ---------------------------------------------------------------
async function benchmarkSingleProof() {
  console.log(`\n[2/4] Benchmarking single full proof generation (${N_SINGLE} runs)...`);
  const times = [];
  for (let i = 0; i < N_SINGLE; i++) {
    const input = await generateWitness(makeInput(2000 + i));

    const t0 = performance.now();
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM_PATH, ZKEY_PATH);
    const t1 = performance.now();

    times.push(t1 - t0);
    console.log(`  run ${i + 1}/${N_SINGLE}: ${(t1 - t0).toFixed(2)} ms`);
  }
  return summarize(times);
}

// ---------------------------------------------------------------
// 3) Batch generation timing (sequential full proofs, off-chain)
// ---------------------------------------------------------------
async function benchmarkBatch(batchSize, repetitions, labelPrefix) {
  console.log(`\nBenchmarking batch of ${batchSize} proofs (${repetitions} repetitions)...`);
  const totalTimes = [];
  for (let r = 0; r < repetitions; r++) {
    const t0 = performance.now();
    for (let i = 0; i < batchSize; i++) {
      const input = await generateWitness(makeInput(3000 + r * 100 + i));
      await snarkjs.groth16.fullProve(input, WASM_PATH, ZKEY_PATH);
    }
    const t1 = performance.now();
    totalTimes.push(t1 - t0);
    console.log(`  ${labelPrefix} repetition ${r + 1}/${repetitions}: ${(t1 - t0).toFixed(2)} ms total`);
  }
  const totalStats = summarize(totalTimes);
  const perProofTimes = totalTimes.map((t) => t / batchSize);
  const perProofStats = summarize(perProofTimes);
  return { total: totalStats, per_proof: perProofStats };
}

// ---------------------------------------------------------------
// Main
// ---------------------------------------------------------------
(async () => {
  const witnessStats = await benchmarkWitnessOnly();
  const singleProofStats = await benchmarkSingleProof();
  const batch5Stats = await benchmarkBatch(5, N_BATCH5, "batch-5");
  const batch20Stats = await benchmarkBatch(20, N_BATCH20, "batch-20");

  const results = {
    generated_at: new Date().toISOString(),
    circuit: "medical_auth.circom",
    proving_system: "Groth16 (BN254)",
    witness_generation: witnessStats,
    single_proof_generation: singleProofStats,
    batch_generation: {
      batch_size_5: batch5Stats,
      batch_size_20: batch20Stats,
    },
  };

  const outFile = path.join(RESULTS_DIR, "proof_generation_benchmark.json");
  fs.writeFileSync(outFile, JSON.stringify(results, null, 2));

  console.log("\n=================================================");
  console.log("SUMMARY (copy these into your table)");
  console.log("=================================================");
  console.log(`Witness generation:        ${witnessStats.mean} ms ± ${witnessStats.std} ms  (n=${witnessStats.n})`);
  console.log(`Single proof generation:   ${singleProofStats.mean} ms ± ${singleProofStats.std} ms  (n=${singleProofStats.n})`);
  console.log(`Batch of 5  (total):       ${batch5Stats.total.mean} ms ± ${batch5Stats.total.std} ms  (n=${batch5Stats.total.n})`);
  console.log(`Batch of 5  (per proof):   ${batch5Stats.per_proof.mean} ms ± ${batch5Stats.per_proof.std} ms`);
  console.log(`Batch of 20 (total):       ${batch20Stats.total.mean} ms ± ${batch20Stats.total.std} ms  (n=${batch20Stats.total.n})`);
  console.log(`Batch of 20 (per proof):   ${batch20Stats.per_proof.mean} ms ± ${batch20Stats.per_proof.std} ms`);
  console.log(`\nFull results saved to: ${outFile}`);
})();