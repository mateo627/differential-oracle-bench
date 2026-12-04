# Failure Modes and Verification Methodology

Benchmarks and fast-path parsers commonly fail silently when optimization introduces subtle specification drift or when timing numbers are collected under irreproducible conditions. This repository treats every failure mode as a first-class invariant.

## 1. RFC 9110 Structured Header List Parsing (`src/parsers.mjs`)

| Failure Mode | Trigger | Required Invariant |
| --- | --- | --- |
| Escaped backslash before closing quote | Input like `a="trail\\", b` where a naive lookbehind `prev !== '\\'` treats `"` as escaped | State machine and fast scanner consume `\\` as a complete `quoted-pair`, so the following `"` closes the string and `, b` splits into a second element. |
| Embedded comma inside quoted string | `foo="a, b", bar` | Naive `split(",")` corrupts values; both parsers treat commas inside quotes as literal characters. |
| Empty list elements and OWS tabs | `, \t , gzip , , br , ` | RFC 9110 Section 5.6.1.2 requires omitting empty elements and trimming OWS (`SP` and `HTAB`) while retaining explicit `""` empty quoted-string tokens. |
| Trailing escape at EOF | `foo="abc\` | Fails closed with `{ ok: false, error: "TRAILING_ESCAPE", index }`. |
| Unclosed quoted string | `foo="abc` | Fails closed with `{ ok: false, error: "UNCLOSED_QUOTE", index: quoteStart }`. |
| Header injection / control characters | Raw `\r`, `\n`, `\0`, or `0x7f` anywhere (including after `\`) | Fails closed with `{ ok: false, error: "INVALID_CONTROL_CHAR", index }`. |

## 2. UTF-16 <-> UTF-8 Line/Column Mapping (`src/parsers.mjs`)

| Failure Mode | Trigger | Required Invariant |
| --- | --- | --- |
| Astral plane surrogate pairs | Emoji / SMP code points (2 UTF-16 code units, 4 UTF-8 bytes) | Fast mapper avoids treating surrogate halves as two 3-byte characters (6 bytes) and produces exact 4-byte widths. |
| Lone high or low surrogates | Unpaired `\uD800` or `\uDC00` | Matches Node `Buffer.from(..., "utf8")` / WHATWG `TextEncoder` replacement semantics: 1 UTF-16 code unit -> 3 UTF-8 bytes (`U+FFFD`). |
| Mid-surrogate UTF-16 probe | Requesting `utf16ToUtf8Offset` at the low surrogate of a valid pair | Fails closed with `{ ok: false, error: "MID_SURROGATE_PAIR" }`. |
| Mid-sequence UTF-8 byte probe | Requesting `utf8ToUtf16Offset` on a continuation byte of a 2/3/4-byte char | Fails closed with `{ ok: false, error: "MID_UTF8_SEQUENCE" }`. |
| Mixed line endings (`\r\n`, `\n`, `\r`) | Windows CRLF vs Unix LF vs legacy CR | `\r\n` counts as a single line break; offsets on `\n` of `\r\n` remain on the terminating line and the next line begins immediately after `\n`. |
| Out-of-bounds or non-integer probes | Negative index, index > length, `NaN`, or float | Fails closed with `{ ok: false, error: "OUT_OF_RANGE" }`. |

## 3. Differential Oracle and Counterexample Shrinking (`src/oracle.mjs`)

| Failure Mode | Trigger | Required Invariant |
| --- | --- | --- |
| Non-reproducible random fuzzing | Using `Math.random()` makes failures impossible to replay | Seeded `mulberry32` PRNG produces byte-identical corpora and `corpusOutputSha256` across runs and machines. |
| Giant unreadable failing inputs | Random 30-char fuzzed input triggers a subtle bug | Deterministic delta-debugging shrinker (`shrinkString`, `shrinkMapperCase`) reduces any divergence to a 1-minimal counterexample before exiting non-zero. |
| Silent partial verification | Only testing happy-path inputs | Generator explicitly mixes valid structured tokens, high-density escape/quote fuzz streams, astral + lone surrogates, mixed newlines, and invalid boundary probes across 60,000 cases. |

## 4. Reproducible Benchmark Harness (`src/bench.mjs`)

| Failure Mode | Trigger | Required Invariant |
| --- | --- | --- |
| Benchmarking a broken optimization | Fast path wins by skipping edge-case handling | Runs a fail-closed correctness parity gate across the full benchmark corpus before collecting any timing samples. |
| Unattributed or dirty-tree numbers | Publishing timings from uncommitted edits or unknown runtime | Computes SHA-256 over all source files + runtime identity (`node`, `v8`, OS, arch, CPU) and supports `--require-clean-git` (exits 2 on dirty working trees). |
| Cold JIT / single-run noise | Reporting mean of 1 cold run | Executes explicit warmup iterations followed by repeated samples and reports `min`, `p25`, `median`, `p75`, `p95`, `p99`, `max`, and `IQR`. |
| Post-hoc receipt editing | Hand-editing reported benchmark JSON | Emits `receiptSha256` computed over the exact serialized receipt body for independent integrity verification. |
