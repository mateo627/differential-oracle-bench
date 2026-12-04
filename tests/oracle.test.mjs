import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

import {
  parseHeaderListReference,
  parseHeaderListFast,
  createLineMapperReference,
  createLineMapperFast
} from "../src/parsers.mjs";
import { runDifferentialOracle } from "../src/oracle.mjs";
import { runBenchmark } from "../src/bench.mjs";

test("rfc9110 header parsers: handle quoted strings, escapes, OWS, empty items, and syntax errors", () => {
  const validCases = [
    ['gzip, br, deflate', ["gzip", "br", "deflate"]],
    [' , \t , foo="a, b" , , bar="c\\"d", baz="end\\\\" , ', ['foo="a, b"', 'bar="c\\"d"', 'baz="end\\\\"']],
    ['""', ['""']],
    ["", []],
    ["   \t  ", []]
  ];

  for (const [input, expected] of validCases) {
    const ref = parseHeaderListReference(input);
    const fast = parseHeaderListFast(input);
    assert.deepEqual(ref, { ok: true, items: expected });
    assert.deepEqual(fast, ref);
  }

  const invalidCases = [
    ['foo="unclosed', "UNCLOSED_QUOTE"],
    ['foo="trail\\', "TRAILING_ESCAPE"],
    ['foo=bar\r\nbaz', "INVALID_CONTROL_CHAR"],
    ['foo="ok\x00bad"', "INVALID_CONTROL_CHAR"]
  ];

  for (const [input, expectedError] of invalidCases) {
    const ref = parseHeaderListReference(input);
    const fast = parseHeaderListFast(input);
    assert.equal(ref.ok, false);
    assert.equal(ref.error, expectedError);
    assert.deepEqual(fast, ref);
  }
});

test("utf16-utf8 line mappers: handle multi-byte UTF-8, surrogate pairs, lone surrogates, and CRLF", () => {
  const sample = "a\u00e9\u4e2d\u{1F680}\r\n\uD800z\nend";
  const ref = createLineMapperReference(sample);
  const fast = createLineMapperFast(sample);

  assert.equal(fast.totalUtf16Units, ref.totalUtf16Units);
  assert.equal(fast.totalUtf8Bytes, ref.totalUtf8Bytes);
  assert.equal(fast.lineCount, ref.lineCount);
  assert.equal(fast.lineCount, 3);

  // Verify every single UTF-16 offset including mid-surrogate and out-of-bounds
  for (let u16 = -1; u16 <= sample.length + 1; u16 += 1) {
    assert.deepEqual(fast.utf16ToUtf8Offset(u16), ref.utf16ToUtf8Offset(u16));
    assert.deepEqual(fast.positionAtUtf16(u16), ref.positionAtUtf16(u16));
  }

  // Verify every single UTF-8 byte offset including mid-sequence and out-of-bounds
  for (let u8 = -1; u8 <= ref.totalUtf8Bytes + 1; u8 += 1) {
    assert.deepEqual(fast.utf8ToUtf16Offset(u8), ref.utf8ToUtf16Offset(u8));
    assert.deepEqual(fast.positionAtUtf8(u8), ref.positionAtUtf8(u8));
  }

  // Explicitly confirm mid-surrogate rejection on rocket emoji at index 3..4
  assert.deepEqual(fast.utf16ToUtf8Offset(4), { ok: false, error: "MID_SURROGATE_PAIR" });
  // Explicitly confirm mid-UTF-8 continuation byte rejection on 2-byte 'é' (bytes 1..2)
  assert.deepEqual(fast.utf8ToUtf16Offset(2), { ok: false, error: "MID_UTF8_SEQUENCE" });
});

test("differential oracle: 60,000 deterministic cases pass with 0 divergences and identical replay hash", () => {
  const receiptA = runDifferentialOracle({
    seed: 0x5eed2026,
    headerCases: 30000,
    mapperCases: 30000
  });

  assert.equal(receiptA.passed, true);
  assert.equal(receiptA.totalCases, 60000);
  assert.equal(receiptA.totalDivergences, 0);
  assert.equal(receiptA.targets.rfc9110HeaderList.divergences, 0);
  assert.equal(receiptA.targets.utf16Utf8LineMapper.divergences, 0);
  assert.match(receiptA.corpusOutputSha256, /^[0-9a-f]{64}$/);
  assert.match(receiptA.receiptSha256, /^[0-9a-f]{64}$/);

  // Re-run smaller slice with same seed to verify deterministic replay
  const replay1 = runDifferentialOracle({ seed: 12345, headerCases: 500, mapperCases: 500 });
  const replay2 = runDifferentialOracle({ seed: 12345, headerCases: 500, mapperCases: 500 });
  assert.equal(replay1.corpusOutputSha256, replay2.corpusOutputSha256);
  assert.equal(replay1.receiptSha256, replay2.receiptSha256);
});

test("differential oracle: catches injected-bug mutants and shrinks to minimal counterexamples", () => {
  // Mutant 1: Header parser bug that ignores escaped backslashes before a closing quote (\\")
  function buggyHeaderParser(input) {
    const len = input.length;
    const items = [];
    let start = 0;
    let inQuote = false;
    let quoteStart = -1;
    for (let i = 0; i < len; i += 1) {
      const code = input.charCodeAt(i);
      if ((code < 0x20 && code !== 0x09) || code === 0x7f) {
        return { ok: false, error: "INVALID_CONTROL_CHAR", index: i };
      }
      if (inQuote) {
        // BUG: looks behind 1 char instead of advancing escape state properly, so \\" stays in quote!
        if (code === 0x22 && input.charCodeAt(i - 1) !== 0x5c) {
          inQuote = false;
          quoteStart = -1;
        }
      } else if (code === 0x22) {
        inQuote = true;
        quoteStart = i;
      } else if (code === 0x2c) {
        const trimmed = input.slice(start, i).replace(/^[ \t]+|[ \t]+$/g, "");
        if (trimmed.length > 0) items.push(trimmed);
        start = i + 1;
      }
    }
    if (inQuote) return { ok: false, error: "UNCLOSED_QUOTE", index: quoteStart };
    const tail = input.slice(start).replace(/^[ \t]+|[ \t]+$/g, "");
    if (tail.length > 0) items.push(tail);
    return { ok: true, items };
  }

  // Mutant 2: Line mapper bug that miscounts 4-byte surrogate pairs as 3 bytes
  function buggyLineMapper(text) {
    const clean = createLineMapperFast(text);
    let buggyTotal = clean.totalUtf8Bytes;
    for (let i = 0; i < text.length - 1; i += 1) {
      const c1 = text.charCodeAt(i);
      const c2 = text.charCodeAt(i + 1);
      if (c1 >= 0xd800 && c1 <= 0xdbff && c2 >= 0xdc00 && c2 <= 0xdfff) {
        buggyTotal -= 1;
        i += 1;
      }
    }
    return {
      ...clean,
      totalUtf8Bytes: buggyTotal
    };
  }

  const mutantReceipt = runDifferentialOracle({
    seed: 0x5eed2026,
    headerCases: 2000,
    mapperCases: 2000,
    headerCandidate: buggyHeaderParser,
    mapperCandidate: buggyLineMapper
  });

  assert.equal(mutantReceipt.passed, false);
  assert.equal(mutantReceipt.targets.rfc9110HeaderList.divergences, 1);
  assert.equal(mutantReceipt.targets.utf16Utf8LineMapper.divergences, 1);

  const headerMin = mutantReceipt.targets.rfc9110HeaderList.minimalCounterexample;
  assert.ok(headerMin !== null);
  assert.ok(headerMin.minimalInput.length <= 4, `Expected shrunk header <= 4 chars, got: ${JSON.stringify(headerMin.minimalInput)}`);
  assert.notDeepEqual(headerMin.referenceOutput, headerMin.candidateOutput);

  const mapperMin = mutantReceipt.targets.utf16Utf8LineMapper.minimalCounterexample;
  assert.ok(mapperMin !== null);
  assert.equal(mapperMin.minimalCase.text.length, 2, "Expected shrunk mapper text to be a single 2-code-unit surrogate pair");
});

test("benchmark harness: generates verifiable SHA-256 receipt and enforces --require-clean-git", () => {
  const receipt = runBenchmark({
    seed: 0xbe1c2026,
    corpusSize: 200,
    warmupRuns: 3,
    measuredRuns: 7,
    requireCleanGit: false
  });

  assert.equal(receipt.correctnessGatePassed, true);
  assert.match(receipt.runtimeIdentity.runtimeSha256, /^[0-9a-f]{64}$/);
  assert.match(receipt.sourceHashes.combinedSha256, /^[0-9a-f]{64}$/);
  assert.match(receipt.receiptSha256, /^[0-9a-f]{64}$/);

  // Independently verify SHA-256 seal over receipt body
  const { receiptSha256, ...body } = receipt;
  const recomputed = crypto
    .createHash("sha256")
    .update(JSON.stringify(body), "utf8")
    .digest("hex");
  assert.equal(receiptSha256, recomputed);

  // Verify quantile ordering invariants
  for (const suite of Object.values(receipt.benchmarks)) {
    for (const impl of [suite.reference, suite.fastPortable]) {
      assert.ok(impl.minMs <= impl.p25Ms);
      assert.ok(impl.p25Ms <= impl.medianMs);
      assert.ok(impl.medianMs <= impl.p75Ms);
      assert.ok(impl.p75Ms <= impl.p95Ms);
      assert.ok(impl.p95Ms <= impl.p99Ms);
      assert.ok(impl.p99Ms <= impl.maxMs);
      assert.ok(impl.iqrMs >= 0);
      assert.ok(impl.opsPerSec > 0);
    }
  }

  // Verify --require-clean-git fails closed on dirty repo and passes on clean repo
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), "dob-git-"));
  try {
    execFileSync("git", ["init"], { cwd: tmpRepo, stdio: "ignore" });
    fs.writeFileSync(path.join(tmpRepo, "README.txt"), "hello\n", "utf8");
    execFileSync("git", ["add", "README.txt"], { cwd: tmpRepo, stdio: "ignore" });
    execFileSync(
      "git",
      ["-c", "user.name=Bench Test", "-c", "user.email=bench@example.invalid", "commit", "-m", "init"],
      { cwd: tmpRepo, stdio: "ignore" }
    );

    const cleanBench = runBenchmark({
      corpusSize: 50,
      warmupRuns: 1,
      measuredRuns: 3,
      requireCleanGit: true,
      cwd: tmpRepo
    });
    assert.equal(cleanBench.git.clean, true);
    assert.match(cleanBench.git.headSha, /^[0-9a-f]{40}$/);

    // Make working tree dirty and confirm fail-closed throw
    fs.writeFileSync(path.join(tmpRepo, "README.txt"), "dirty\n", "utf8");
    assert.throws(
      () =>
        runBenchmark({
          corpusSize: 50,
          warmupRuns: 1,
          measuredRuns: 3,
          requireCleanGit: true,
          cwd: tmpRepo
        }),
      /--require-clean-git failed closed/
    );
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});
