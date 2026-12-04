#!/usr/bin/env node
/**
 * Failure-modes-first reproducible benchmark harness.
 *
 * Enforces:
 * - Runtime and source-file SHA-256 identity fingerprinting
 * - Optional --require-clean-git guard (fails closed on dirty working tree)
 * - Correctness parity gate before timing (refuses to publish benchmarks if fast != reference)
 * - Explicit warmup iterations followed by repeated measured runs
 * - Robust distribution stats (min, p25, median, p75, p95, p99, max, IQR)
 * - SHA-256-sealed JSON receipt output
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  parseHeaderListReference,
  parseHeaderListFast,
  createLineMapperReference,
  createLineMapperFast
} from "./parsers.mjs";
import { mulberry32, generateHeaderCase, generateMapperCase } from "./oracle.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

export function sha256File(filePath) {
  const bytes = fs.readFileSync(filePath);
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

export function computeSourceHashes(rootDir = REPO_ROOT) {
  const files = ["src/parsers.mjs", "src/oracle.mjs", "src/bench.mjs"];
  const hashes = {};
  const combined = crypto.createHash("sha256");
  for (const rel of files) {
    const abs = path.join(rootDir, rel);
    const digest = sha256File(abs);
    hashes[rel] = digest;
    combined.update(`${rel}:${digest}\n`);
  }
  return {
    files: hashes,
    combinedSha256: combined.digest("hex")
  };
}

export function getRuntimeIdentity(sourceHashes) {
  const cpus = os.cpus();
  const identity = {
    nodeVersion: process.version,
    v8Version: process.versions.v8,
    platform: process.platform,
    arch: process.arch,
    cpuModel: (cpus[0]?.model ?? "unknown").trim(),
    cpuCount: cpus.length,
    sourceCombinedSha256: sourceHashes.combinedSha256
  };
  const runtimeSha256 = crypto
    .createHash("sha256")
    .update(JSON.stringify(identity), "utf8")
    .digest("hex");
  return { ...identity, runtimeSha256 };
}

/**
 * Inspects git status in cwd. When requireClean is true, returns ok: false
 * if cwd is not a git repository or has uncommitted changes.
 */
export function checkGitClean(cwd = REPO_ROOT) {
  try {
    const status = execFileSync("git", ["status", "--porcelain"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"]
    }).trim();
    const head = execFileSync("git", ["rev-parse", "HEAD"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"]
    }).trim();
    const clean = status.length === 0;
    return {
      isGitRepo: true,
      clean,
      headSha: head,
      dirtyEntries: clean ? [] : status.split(/\r?\n/)
    };
  } catch (err) {
    return {
      isGitRepo: false,
      clean: false,
      headSha: null,
      error: err.message
    };
  }
}

function quantile(sorted, q) {
  if (sorted.length === 0) return 0;
  const pos = (sorted.length - 1) * q;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  if (lo === hi) return sorted[lo];
  const weight = pos - lo;
  return sorted[lo] * (1 - weight) + sorted[hi] * weight;
}

export function computeStats(samplesMs, opsPerSample) {
  if (!Array.isArray(samplesMs) || samplesMs.length === 0) {
    throw new Error("samplesMs must be a non-empty array.");
  }
  const sorted = [...samplesMs].sort((a, b) => a - b);
  const minMs = sorted[0];
  const p25Ms = quantile(sorted, 0.25);
  const medianMs = quantile(sorted, 0.5);
  const p75Ms = quantile(sorted, 0.75);
  const p95Ms = quantile(sorted, 0.95);
  const p99Ms = quantile(sorted, 0.99);
  const maxMs = sorted[sorted.length - 1];
  const iqrMs = p75Ms - p25Ms;
  const opsPerSec = medianMs > 0 ? Math.round((opsPerSample / medianMs) * 1000) : 0;

  return {
    samples: sorted.length,
    opsPerSample,
    minMs: Number(minMs.toFixed(4)),
    p25Ms: Number(p25Ms.toFixed(4)),
    medianMs: Number(medianMs.toFixed(4)),
    p75Ms: Number(p75Ms.toFixed(4)),
    p95Ms: Number(p95Ms.toFixed(4)),
    p99Ms: Number(p99Ms.toFixed(4)),
    maxMs: Number(maxMs.toFixed(4)),
    iqrMs: Number(iqrMs.toFixed(4)),
    opsPerSec
  };
}

function measureFunction(fn, warmupRuns, measuredRuns) {
  let sink = 0;
  for (let w = 0; w < warmupRuns; w += 1) {
    sink ^= fn();
  }

  const samplesMs = [];
  for (let r = 0; r < measuredRuns; r += 1) {
    const t0 = process.hrtime.bigint();
    sink ^= fn();
    const t1 = process.hrtime.bigint();
    samplesMs.push(Number(t1 - t0) / 1e6);
  }
  return { samplesMs, sink };
}

export function runBenchmark({
  seed = 0xbe1c2026,
  corpusSize = 1000,
  warmupRuns = 20,
  measuredRuns = 25,
  requireCleanGit = false,
  cwd = REPO_ROOT
} = {}) {
  const gitState = checkGitClean(cwd);
  if (requireCleanGit && !gitState.clean) {
    throw new Error(
      `--require-clean-git failed closed: ${
        gitState.isGitRepo
          ? `working tree has ${gitState.dirtyEntries.length} uncommitted change(s)`
          : "directory is not a clean git repository"
      }.`
    );
  }

  const sourceHashes = computeSourceHashes(REPO_ROOT);
  const runtimeIdentity = getRuntimeIdentity(sourceHashes);

  const rng = mulberry32(seed);
  const headerCorpus = [];
  for (let i = 0; i < corpusSize; i += 1) {
    headerCorpus.push(generateHeaderCase(rng, i));
  }
  const mapperCorpus = [];
  for (let i = 0; i < corpusSize; i += 1) {
    mapperCorpus.push(generateMapperCase(rng, i));
  }

  // Fail-closed correctness gate before benchmarking
  for (let i = 0; i < corpusSize; i += 1) {
    const refH = JSON.stringify(parseHeaderListReference(headerCorpus[i]));
    const fastH = JSON.stringify(parseHeaderListFast(headerCorpus[i]));
    if (refH !== fastH) {
      throw new Error(`Correctness gate failed on header corpus index ${i}.`);
    }
    const tc = mapperCorpus[i];
    const refM = createLineMapperReference(tc.text);
    const fastM = createLineMapperFast(tc.text);
    if (
      JSON.stringify(refM.positionAtUtf16(tc.utf16Probe)) !==
      JSON.stringify(fastM.positionAtUtf16(tc.utf16Probe))
    ) {
      throw new Error(`Correctness gate failed on mapper corpus index ${i}.`);
    }
  }

  const headerRefRun = measureFunction(
    () => {
      let acc = 0;
      for (let i = 0; i < headerCorpus.length; i += 1) {
        const res = parseHeaderListReference(headerCorpus[i]);
        acc += res.ok ? res.items.length : res.index;
      }
      return acc;
    },
    warmupRuns,
    measuredRuns
  );

  const headerFastRun = measureFunction(
    () => {
      let acc = 0;
      for (let i = 0; i < headerCorpus.length; i += 1) {
        const res = parseHeaderListFast(headerCorpus[i]);
        acc += res.ok ? res.items.length : res.index;
      }
      return acc;
    },
    warmupRuns,
    measuredRuns
  );

  const mapperRefRun = measureFunction(
    () => {
      let acc = 0;
      for (let i = 0; i < mapperCorpus.length; i += 1) {
        const tc = mapperCorpus[i];
        const m = createLineMapperReference(tc.text);
        const p = m.positionAtUtf16(tc.utf16Probe);
        acc += p.ok ? p.utf8Offset : 1;
      }
      return acc;
    },
    warmupRuns,
    measuredRuns
  );

  const mapperFastRun = measureFunction(
    () => {
      let acc = 0;
      for (let i = 0; i < mapperCorpus.length; i += 1) {
        const tc = mapperCorpus[i];
        const m = createLineMapperFast(tc.text);
        const p = m.positionAtUtf16(tc.utf16Probe);
        acc += p.ok ? p.utf8Offset : 1;
      }
      return acc;
    },
    warmupRuns,
    measuredRuns
  );

  const headerRefStats = computeStats(headerRefRun.samplesMs, corpusSize);
  const headerFastStats = computeStats(headerFastRun.samplesMs, corpusSize);
  const mapperRefStats = computeStats(mapperRefRun.samplesMs, corpusSize);
  const mapperFastStats = computeStats(mapperFastRun.samplesMs, corpusSize);

  const receiptBody = {
    schema: "reproducible-bench-receipt/v1",
    timestampIso: new Date().toISOString(),
    config: {
      seed,
      corpusSize,
      warmupRuns,
      measuredRuns,
      requireCleanGit
    },
    git: {
      isGitRepo: gitState.isGitRepo,
      clean: gitState.clean,
      headSha: gitState.headSha
    },
    runtimeIdentity,
    sourceHashes,
    correctnessGatePassed: true,
    benchmarks: {
      rfc9110HeaderList: {
        reference: headerRefStats,
        fastPortable: headerFastStats,
        speedupVsReference: Number((headerRefStats.medianMs / Math.max(headerFastStats.medianMs, 0.0001)).toFixed(2))
      },
      utf16Utf8LineMapper: {
        reference: mapperRefStats,
        fastPortable: mapperFastStats,
        speedupVsReference: Number((mapperRefStats.medianMs / Math.max(mapperFastStats.medianMs, 0.0001)).toFixed(2))
      }
    }
  };

  const receiptSha256 = crypto
    .createHash("sha256")
    .update(JSON.stringify(receiptBody), "utf8")
    .digest("hex");

  return {
    ...receiptBody,
    receiptSha256
  };
}

function parseCliArgs(argv) {
  const opts = {
    requireCleanGit: false
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--require-clean-git") {
      opts.requireCleanGit = true;
    } else if (arg === "--seed" && argv[i + 1]) {
      opts.seed = Number.parseInt(argv[i + 1], 10);
      i += 1;
    } else if (arg === "--corpus" && argv[i + 1]) {
      opts.corpusSize = Number.parseInt(argv[i + 1], 10);
      i += 1;
    } else if (arg === "--runs" && argv[i + 1]) {
      opts.measuredRuns = Number.parseInt(argv[i + 1], 10);
      i += 1;
    } else if (arg === "--warmup" && argv[i + 1]) {
      opts.warmupRuns = Number.parseInt(argv[i + 1], 10);
      i += 1;
    }
  }
  return opts;
}

const isDirectEntry =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  try {
    const opts = parseCliArgs(process.argv.slice(2));
    const receipt = runBenchmark(opts);
    console.log(JSON.stringify(receipt, null, 2));
  } catch (err) {
    console.error(JSON.stringify({ ok: false, error: err.message }));
    process.exit(2);
  }
}
