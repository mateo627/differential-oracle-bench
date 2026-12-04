#!/usr/bin/env node
/**
 * Seeded PRNG (mulberry32) synthetic differential oracle.
 *
 * Executes 60,000 deterministic differential test cases by default (30,000 RFC 9110
 * HTTP header lists + 30,000 UTF-16/UTF-8 line-column mapper probes), comparing the
 * fast zero-Buffer portable implementation against the strict reference implementation
 * byte-for-byte. On any divergence, automatically shrinks the failing input to a
 * minimal counterexample via deterministic delta debugging.
 */

import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  parseHeaderListReference,
  parseHeaderListFast,
  createLineMapperReference,
  createLineMapperFast
} from "./parsers.mjs";

export const DEFAULT_SEED = 0x5eed2026;
export const DEFAULT_HEADER_CASES = 30000;
export const DEFAULT_MAPPER_CASES = 30000;

/**
 * Deterministic 32-bit mulberry32 PRNG returning floats in [0, 1).
 */
export function mulberry32(seed) {
  let a = seed >>> 0;
  return function next() {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randInt(rng, min, maxInclusive) {
  return min + Math.floor(rng() * (maxInclusive - min + 1));
}

function pick(rng, arr) {
  return arr[Math.floor(rng() * arr.length)];
}

const HEADER_TOKENS = [
  "gzip",
  "br",
  "deflate",
  "no-cache",
  "max-age=3600",
  'foo="a, b"',
  'bar="x\\"y"',
  'baz="trail\\\\"',
  'qux="\\\\\\"nested"',
  '""',
  "text/html;q=0.9",
  "v=1",
  "token_42",
  "obs-\u00e9"
];

const HEADER_DELIMS = [",", ", ", " , ", "\t,\t", ",,", " , , ", " ", "\t"];
const HEADER_FRAGMENTS = [
  '"',
  "\\",
  ",",
  " ",
  "\t",
  "a",
  "b",
  "=",
  ";",
  '\\"',
  "\\\\",
  '\\\\"',
  "\x00",
  "\r",
  "\n",
  "\x7f"
];

export function generateHeaderCase(rng, index) {
  // Deterministic adversarial edge cases first
  const fixedEdgeCases = [
    "",
    "   \t  ",
    ",,,",
    " , \t , ",
    '""',
    'a="b,c", d="e\\"f", g="h\\\\", i="j\\\\\\"k"',
    'unclosed="abc',
    'trailing="abc\\',
    'ctl="abc\r\ndef"',
    "plain\x00nul",
    'esc_tab="a\\\tb", ok',
    'esc_ctl="a\\\nb"'
  ];
  if (index < fixedEdgeCases.length) {
    return fixedEdgeCases[index];
  }

  const mode = rng();
  if (mode < 0.65) {
    // Structured valid-heavy list with occasional malformed quote/escape injection
    const parts = randInt(rng, 1, 7);
    let out = rng() < 0.2 ? pick(rng, [" ", "\t", ","]) : "";
    for (let i = 0; i < parts; i += 1) {
      if (i > 0) {
        out += pick(rng, HEADER_DELIMS);
      }
      out += pick(rng, HEADER_TOKENS);
    }
    if (rng() < 0.08) {
      out += pick(rng, ['"unclosed', '"bad\\', "\n", "\x7f"]);
    }
    return out;
  }

  // Pure character-level fuzzed fragment stream (high quote/backslash/comma density)
  const len = randInt(rng, 0, 28);
  let out = "";
  for (let i = 0; i < len; i += 1) {
    // Keep CTL chars rare so most inputs exercise deep quote/escape states
    const poolEnd = rng() < 0.04 ? HEADER_FRAGMENTS.length : HEADER_FRAGMENTS.length - 4;
    out += HEADER_FRAGMENTS[Math.floor(rng() * poolEnd)];
  }
  return out;
}

const MAPPER_ATOMS = [
  "a",
  "Z",
  "0",
  " ",
  "\t",
  "\n",
  "\r\n",
  "\r",
  "\u00e9", // 2-byte UTF-8 (Latin)
  "\u03a9", // 2-byte UTF-8 (Greek)
  "\u4e2d", // 3-byte UTF-8 (CJK)
  "\u20ac", // 3-byte UTF-8 (Euro)
  "\u{1F680}", // 4-byte UTF-8 (surrogate pair rocket)
  "\u{1D11E}", // 4-byte UTF-8 (surrogate pair musical symbol)
  "\uD800", // lone high surrogate (3-byte U+FFFD)
  "\uDC00" // lone low surrogate (3-byte U+FFFD)
];

export function generateMapperCase(rng, index) {
  const fixedTexts = [
    "",
    "\n",
    "\r\n",
    "\r",
    "ascii only\nsecond line",
    "\u{1F680}\u{1F680}\r\n\u4e2d\u00e9",
    "\uD800\uD800\uDC00\uDC00",
    "a\r\nb\rc\n\u{1D11E}d"
  ];

  let text;
  if (index < fixedTexts.length) {
    text = fixedTexts[index];
  } else {
    const count = randInt(rng, 0, 24);
    let out = "";
    for (let i = 0; i < count; i += 1) {
      out += pick(rng, MAPPER_ATOMS);
    }
    text = out;
  }

  // Pick both utf16 and utf8 probe offsets including boundaries, mid-char, and out-of-bounds
  const maxUtf8Estimate = text.length * 3 + 2;
  const utf16Probe =
    rng() < 0.05
      ? pick(rng, [-1, text.length + 1, text.length])
      : randInt(rng, 0, text.length);
  const utf8Probe =
    rng() < 0.05
      ? pick(rng, [-1, maxUtf8Estimate])
      : randInt(rng, 0, maxUtf8Estimate);

  return { text, utf16Probe, utf8Probe };
}

/**
 * Deterministic delta-debugging string shrinker (ddmin + single-char deletion + simplification).
 * Given a failing predicate(str) === true, shrinks str to a 1-minimal counterexample.
 */
export function shrinkString(input, failsPredicate, maxSteps = 2000) {
  let best = input;
  let steps = 0;

  if (!failsPredicate(best)) {
    return { minimal: best, steps: 0, originalLength: input.length, minimalLength: best.length };
  }

  // 1. Binary chunk deletion (ddmin style)
  let granularity = 2;
  while (best.length >= 2 && steps < maxSteps) {
    let reduced = false;
    const chunkSize = Math.max(1, Math.floor(best.length / granularity));
    for (let start = 0; start < best.length && steps < maxSteps; start += chunkSize) {
      const candidate = best.slice(0, start) + best.slice(start + chunkSize);
      steps += 1;
      if (candidate.length < best.length && failsPredicate(candidate)) {
        best = candidate;
        reduced = true;
        break;
      }
    }
    if (reduced) {
      granularity = Math.max(2, granularity - 1);
    } else if (granularity < best.length) {
      granularity = Math.min(best.length, granularity * 2);
    } else {
      break;
    }
  }

  // 2. Single-character deletion fixpoint
  let changed = true;
  while (changed && best.length > 0 && steps < maxSteps) {
    changed = false;
    for (let i = 0; i < best.length && steps < maxSteps; i += 1) {
      const candidate = best.slice(0, i) + best.slice(i + 1);
      steps += 1;
      if (failsPredicate(candidate)) {
        best = candidate;
        changed = true;
        break;
      }
    }
  }

  // 3. Character simplification toward minimal ASCII 'a'
  for (let i = 0; i < best.length && steps < maxSteps; i += 1) {
    if (best[i] === "a") continue;
    const candidate = best.slice(0, i) + "a" + best.slice(i + 1);
    steps += 1;
    if (failsPredicate(candidate)) {
      best = candidate;
    }
  }

  return {
    minimal: best,
    steps,
    originalLength: input.length,
    minimalLength: best.length
  };
}

/**
 * Shrinks a failing mapper test case { text, utf16Probe, utf8Probe }.
 */
export function shrinkMapperCase(failingCase, failsPredicate, maxSteps = 2000) {
  let best = { ...failingCase };
  let steps = 0;

  if (!failsPredicate(best)) {
    return { minimal: best, steps: 0 };
  }

  // Shrink text while keeping probes in range or trying clamped probes
  let changed = true;
  while (changed && best.text.length > 0 && steps < maxSteps) {
    changed = false;
    for (let i = 0; i < best.text.length && steps < maxSteps; i += 1) {
      // Try removing surrogate pair as a unit first, then single code unit
      const c = best.text.charCodeAt(i);
      const isPair =
        c >= 0xd800 &&
        c <= 0xdbff &&
        i + 1 < best.text.length &&
        best.text.charCodeAt(i + 1) >= 0xdc00 &&
        best.text.charCodeAt(i + 1) <= 0xdfff;
      const removeLen = isPair ? 2 : 1;
      const nextText = best.text.slice(0, i) + best.text.slice(i + removeLen);

      const candidateProbes = [
        { text: nextText, utf16Probe: Math.min(best.utf16Probe, nextText.length), utf8Probe: best.utf8Probe },
        { text: nextText, utf16Probe: Math.max(0, best.utf16Probe - removeLen), utf8Probe: Math.max(0, best.utf8Probe - 1) }
      ];

      for (const cand of candidateProbes) {
        steps += 1;
        if (failsPredicate(cand)) {
          best = cand;
          changed = true;
          break;
        }
      }
      if (changed) break;
    }
  }

  // Shrink probes toward 0
  while (best.utf16Probe > 0 && steps < maxSteps) {
    const cand = { ...best, utf16Probe: best.utf16Probe - 1 };
    steps += 1;
    if (failsPredicate(cand)) {
      best = cand;
    } else {
      break;
    }
  }
  while (best.utf8Probe > 0 && steps < maxSteps) {
    const cand = { ...best, utf8Probe: best.utf8Probe - 1 };
    steps += 1;
    if (failsPredicate(cand)) {
      best = cand;
    } else {
      break;
    }
  }

  return { minimal: best, steps };
}

function compareMapperCase(testCase, refFactory, fastFactory) {
  const ref = refFactory(testCase.text);
  const fast = fastFactory(testCase.text);

  if (ref.totalUtf8Bytes !== fast.totalUtf8Bytes || ref.lineCount !== fast.lineCount) {
    return {
      equal: false,
      ref: { totalUtf8Bytes: ref.totalUtf8Bytes, lineCount: ref.lineCount },
      fast: { totalUtf8Bytes: fast.totalUtf8Bytes, lineCount: fast.lineCount }
    };
  }

  const refPos16 = ref.positionAtUtf16(testCase.utf16Probe);
  const fastPos16 = fast.positionAtUtf16(testCase.utf16Probe);
  const refPos16Json = JSON.stringify(refPos16);
  const fastPos16Json = JSON.stringify(fastPos16);
  if (refPos16Json !== fastPos16Json) {
    return { equal: false, probe: "positionAtUtf16", ref: refPos16, fast: fastPos16 };
  }

  const refPos8 = ref.positionAtUtf8(testCase.utf8Probe);
  const fastPos8 = fast.positionAtUtf8(testCase.utf8Probe);
  const refPos8Json = JSON.stringify(refPos8);
  const fastPos8Json = JSON.stringify(fastPos8);
  if (refPos8Json !== fastPos8Json) {
    return { equal: false, probe: "positionAtUtf8", ref: refPos8, fast: fastPos8 };
  }

  return { equal: true, digestChunk: `${ref.totalUtf8Bytes}:${refPos16Json}:${refPos8Json}` };
}

/**
 * Runs the seeded differential oracle across both targets, returning a
 * SHA-256-sealed verification receipt. Automatically shrinks the first divergence
 * per target if any discrepancy is found.
 */
export function runDifferentialOracle({
  seed = DEFAULT_SEED,
  headerCases = DEFAULT_HEADER_CASES,
  mapperCases = DEFAULT_MAPPER_CASES,
  headerReference = parseHeaderListReference,
  headerCandidate = parseHeaderListFast,
  mapperReference = createLineMapperReference,
  mapperCandidate = createLineMapperFast
} = {}) {
  const startNs = process.hrtime.bigint();
  const rng = mulberry32(seed);
  const corpusHasher = crypto.createHash("sha256");

  let headerDivergences = 0;
  let headerMinimalCounterexample = null;

  for (let i = 0; i < headerCases; i += 1) {
    const input = generateHeaderCase(rng, i);
    const refOut = headerReference(input);
    const fastOut = headerCandidate(input);
    const refJson = JSON.stringify(refOut);
    const fastJson = JSON.stringify(fastOut);
    corpusHasher.update(`H:${i}:${refJson}\n`);

    if (refJson !== fastJson) {
      headerDivergences += 1;
      if (!headerMinimalCounterexample) {
        const shrunk = shrinkString(
          input,
          (cand) => JSON.stringify(headerReference(cand)) !== JSON.stringify(headerCandidate(cand))
        );
        headerMinimalCounterexample = {
          caseIndex: i,
          originalInput: input,
          minimalInput: shrunk.minimal,
          shrinkSteps: shrunk.steps,
          referenceOutput: headerReference(shrunk.minimal),
          candidateOutput: headerCandidate(shrunk.minimal)
        };
        break;
      }
    }
  }

  let mapperDivergences = 0;
  let mapperMinimalCounterexample = null;

  for (let i = 0; i < mapperCases; i += 1) {
    const testCase = generateMapperCase(rng, i);
    const cmp = compareMapperCase(testCase, mapperReference, mapperCandidate);
    if (cmp.equal) {
      corpusHasher.update(`M:${i}:${cmp.digestChunk}\n`);
    } else {
      mapperDivergences += 1;
      if (!mapperMinimalCounterexample) {
        const shrunk = shrinkMapperCase(
          testCase,
          (cand) => !compareMapperCase(cand, mapperReference, mapperCandidate).equal
        );
        const minCmp = compareMapperCase(shrunk.minimal, mapperReference, mapperCandidate);
        mapperMinimalCounterexample = {
          caseIndex: i,
          originalCase: testCase,
          minimalCase: shrunk.minimal,
          shrinkSteps: shrunk.steps,
          divergence: minCmp
        };
        break;
      }
    }
  }

  const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
  const totalCases = headerCases + mapperCases;
  const totalDivergences = headerDivergences + mapperDivergences;
  const corpusOutputSha256 = corpusHasher.digest("hex");

  const receiptBody = {
    schema: "differential-oracle-receipt/v1",
    seed,
    totalCases,
    targets: {
      rfc9110HeaderList: {
        cases: headerCases,
        divergences: headerDivergences,
        minimalCounterexample: headerMinimalCounterexample
      },
      utf16Utf8LineMapper: {
        cases: mapperCases,
        divergences: mapperDivergences,
        minimalCounterexample: mapperMinimalCounterexample
      }
    },
    totalDivergences,
    passed: totalDivergences === 0,
    corpusOutputSha256
  };

  const receiptSha256 = crypto
    .createHash("sha256")
    .update(JSON.stringify(receiptBody), "utf8")
    .digest("hex");

  return {
    ...receiptBody,
    elapsedMs: Number(elapsedMs.toFixed(2)),
    receiptSha256
  };
}

function parseCliArgs(argv) {
  const opts = {
    seed: DEFAULT_SEED,
    headerCases: DEFAULT_HEADER_CASES,
    mapperCases: DEFAULT_MAPPER_CASES
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--seed" && argv[i + 1]) {
      opts.seed = Number.parseInt(argv[i + 1], 10);
      i += 1;
    } else if (arg === "--cases" && argv[i + 1]) {
      const total = Number.parseInt(argv[i + 1], 10);
      opts.headerCases = Math.ceil(total / 2);
      opts.mapperCases = Math.floor(total / 2);
      i += 1;
    }
  }
  return opts;
}

const isDirectEntry =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  const opts = parseCliArgs(process.argv.slice(2));
  const receipt = runDifferentialOracle(opts);
  console.log(JSON.stringify(receipt, null, 2));
  if (!receipt.passed) {
    process.exit(1);
  }
}
