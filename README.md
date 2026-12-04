# differential-oracle-bench

Clean-room, zero-external-dependency Node.js ESM reference implementation of a failure-modes-first reproducible benchmark harness and seeded synthetic differential oracle.

## Architecture

```text
   mulberry32(seed) ------> Synthetic + Adversarial Corpus Generator
                                      |
              +-----------------------+-----------------------+
              |                                               |
              v                                               v
   +-------------------------+                     +-------------------------+
   | Target A: RFC 9110      |                     | Target B: UTF-16 <->    |
   | HTTP Header List Parser |                     | UTF-8 Line/Col Mapper   |
   +-------------------------+                     +-------------------------+
   | Reference FSM           |                     | Reference Buffer-backed |
   | vs                      |                     | vs                      |
   | Fast Zero-Buffer Slice  |                     | Fast Int32Array Binary  |
   +------------+------------+                     +------------+------------+
                |                                               |
                +-----------------------+-----------------------+
                                        |
                                        v
                     +------------------------------------+
                     | Differential Oracle (src/oracle)   |
                     | - 60,000 deterministic cases       |
                     | - Byte-for-byte parity check       |
                     | - Delta-debug counterexample       |
                     |   shrinker on any divergence       |
                     | - SHA-256 sealed JSON receipt      |
                     +------------------+-----------------+
                                        |
                                        v
                     +------------------------------------+
                     | Reproducible Bench (src/bench)     |
                     | - Correctness gate before timing   |
                     | - Source + runtime SHA-256 ID      |
                     | - Optional --require-clean-git     |
                     | - Warmup + median/p95/p99/IQR      |
                     | - SHA-256 sealed JSON receipt      |
                     +------------------------------------+
```

## Components

- `src/parsers.mjs`: Two independent implementations (strict reference vs fast zero-Buffer portable) for:
  1. RFC 9110 structured comma-separated HTTP header lists (`parseHeaderListReference` vs `parseHeaderListFast`).
  2. UTF-16 code-unit <-> UTF-8 byte-offset line/column mappers (`createLineMapperReference` vs `createLineMapperFast`).
- `src/oracle.mjs`: Seeded `mulberry32` synthetic differential oracle running 60,000 deterministic cases by default (30,000 per target) with automatic minimal counterexample shrinking (`shrinkString`, `shrinkMapperCase`) and SHA-256 receipt output.
- `src/bench.mjs`: Failure-modes-first benchmark driver enforcing source and runtime SHA-256 identity, optional `--require-clean-git`, correctness gate before timing, warmup runs, repeated measured samples (`median`, `p95`, `p99`, `IQR`), and SHA-256-sealed JSON receipt output.
- `tests/oracle.test.mjs`: `node:test` suite covering edge cases, 60,000-case zero-divergence verification, deterministic replay, injected-bug mutant detection + shrinking, and benchmark receipt + `--require-clean-git` invariants.

## Quickstart

Requires Node.js >= 20 (zero runtime npm dependencies; no `npm install` needed).

```bash
# Run unit, 60k differential, mutant-shrinking, and benchmark tests
npm test

# Run the standalone 60,000-case seeded differential oracle
npm run oracle

# Run the reproducible benchmark harness (add -- --require-clean-git in git checkouts)
npm run bench
```

## Verified Output

### `npm test`

```text
> differential-oracle-bench@1.0.0 test
> node --test tests/oracle.test.mjs

✔ rfc9110 header parsers: handle quoted strings, escapes, OWS, empty items, and syntax errors
✔ utf16-utf8 line mappers: handle multi-byte UTF-8, surrogate pairs, lone surrogates, and CRLF
✔ differential oracle: 60,000 deterministic cases pass with 0 divergences and identical replay hash
✔ differential oracle: catches injected-bug mutants and shrinks to minimal counterexamples
✔ benchmark harness: generates verifiable SHA-256 receipt and enforces --require-clean-git
ℹ tests 5
ℹ pass 5
ℹ fail 0
```

### `npm run oracle`

```json
{
  "schema": "differential-oracle-receipt/v1",
  "seed": 1592598566,
  "totalCases": 60000,
  "targets": {
    "rfc9110HeaderList": {
      "cases": 30000,
      "divergences": 0,
      "minimalCounterexample": null
    },
    "utf16Utf8LineMapper": {
      "cases": 30000,
      "divergences": 0,
      "minimalCounterexample": null
    }
  },
  "totalDivergences": 0,
  "passed": true,
  "corpusOutputSha256": "200d0ccca7ce8657ff4f164e9da187b8b34d41c8d04ffdec238a6b57cef4f16a",
  "receiptSha256": "fe70308899a3da8143e866cde7e934e249633f8ec54d03a3f4d0097c641ff190"
}
```

## Failure Modes

See [FAILURE_MODES.md](./FAILURE_MODES.md) for the complete failure-mode matrix and benchmark integrity invariants.

## License

MIT License. Copyright (c) 2026 Mateo Cafferata.
