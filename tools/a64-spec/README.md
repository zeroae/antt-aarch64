# Offline Arm `ISA_A64_xml` (`2026-06`) Specification Tooling

Offline Python tooling (standard library only) for processing Arm's pinned `ISA_A64_xml_A_profile-2026-06.tar.gz` specification archive on demand without ever committing or redistributing Arm XML files (ADR-0001-005, ADR-0001-012).

## Non-Redistribution Policy

- This repository stores **only** the official Arm CDN URL and verified SHA-256 digest in [`manifest.py`](manifest.py).
- [`fetch.py`](fetch.py) downloads, verifies SHA-256, and unpacks XML files strictly into a gitignored local cache (`.antt-cache/a64-spec/` by default), refusing any non-gitignored path inside the repository.
- Zero `.xml` files are ever tracked in git (enforced by `./check.sh` and unit tests).

## Modules

- **`manifest.py`**: Pinned `2026-06` Arm CDN URL, SHA-256 digest, ARMv8.2-A + `FEAT_LSE` + `FEAT_FP` + optional `FEAT_FP16` + `FEAT_AdvSIMD` + `FEAT_CRC32` + `FEAT_RDM` feature filter (excluding optional crypto `FEAT_AES`, 64-bit `FEAT_PMULL`, `FEAT_SHA*`, and ARMv8.3+/SVE/SME), and Encoding Class lists.
- **`fetch.py`**: On-demand archive downloader, SHA-256 verifier, path-traversal-safe extractor, and gitignore safety guard.
- **`xml_parser.py`**: Deterministic parser over `encodingindex.xml` and per-instruction `<instructionsection>` XMLs extracting 32-bit fixed masks/values, `(0)`/`(1)` canonical `should_be` bits, flat `!=` negative constraints, feature tags, unallocated rows, and 8-bit `PMULL` narrowing.
- **`gen_tables.py`**: Deterministic sparse FP/AdvSIMD opcode reference table generator emitting `antt fmt`-compatible AnTT source (`aarch64/AArch64/Codec/FpSimdTables.antt`: `SparseOpEntry`, `lookupSparseOp`, per-class `*Table`) with `--check` drift verification. `FpSimdTables` is the XML-derived sparse opcode reference table cross-checked against the bijective bitfield codecs by `tools/a64-spec/audit.py` (excluded from `AArch64.Proofs.Unfold.FpSimd`).
- **`audit.py`**: Mechanical 82-Encoding-Class auditor (all 80 base+LSE+FP+FP16+AdvSIMD+CRC32 classes plus 2 `FEAT_RDM` classes = 82 baseline classes, 100% implemented) cross-checking flat bitmasks, fixed opcode bits, feature gates, flat `!=` constraints, explicit XML `UNALLOCATED` rows, and non-baseline exclusions against real `AArch64.Decode.decode` inside AnTT, with a small code-reviewed `ASL_ALLOWLIST`.
- **`emit_vectors.py`**: Independent deterministic 32-bit test-vector emitter (valid encodings, boundary bitfields, feature-gated `FEAT_FP16`/`FEAT_RDM`/`FEAT_LSE`/`FEAT_CRC32` words, and nearby single-bit-flip `UNALLOCATED` words) outputting JSONL/JSON and `tools/diff-harness/corpus.py` `TestCase`s.

## Usage

```bash
# 1. Fetch & verify Arm ISA_A64_xml (2026-06) into gitignored .antt-cache/a64-spec/
python3 tools/a64-spec/fetch.py --verify-only

# 2. Generate or drift-check sparse FP/AdvSIMD opcode reference tables
python3 tools/a64-spec/gen_tables.py --offline --output aarch64/AArch64/Codec/FpSimdTables.antt
python3 tools/a64-spec/gen_tables.py --offline --output aarch64/AArch64/Codec/FpSimdTables.antt --check

# 3. Mechanically audit all 82 implemented ARMv8.2-A baseline classes
python3 tools/a64-spec/audit.py --offline --all

# 4. Emit independent deterministic Differential Harness test vectors
python3 tools/a64-spec/emit_vectors.py --offline --output .antt-cache/a64-spec/vectors.jsonl

# 5. Run all unit & integration tests
python3 -m unittest discover -s tools/a64-spec/tests -v
```
