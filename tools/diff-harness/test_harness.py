#!/usr/bin/env python3
"""TDD integration tests for the Tier 1 native AArch64 Differential Harness."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
NATIVE_C = HERE / "native_exec.c"
TRAMPOLINE_S = HERE / "trampoline.S"
NATIVE_BIN = HERE / ".antt" / "native_exec"
MASK64 = (1 << 64) - 1


def compile_native_exec() -> Path:
    NATIVE_BIN.parent.mkdir(parents=True, exist_ok=True)
    subprocess.check_call(
        ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(NATIVE_BIN), str(NATIVE_C), str(TRAMPOLINE_S)]
    )
    return NATIVE_BIN


def run_native_one(
    words: list[int],
    x: list[int] | None = None,
    v: list[int] | None = None,
    sp: int = 0xDEAD_BEEF_1234_5679,
    nzcv: int = 0,
    tpidr: int = 0x1122_3344_5566_7788,
    fpcr: int = 0,
    fpsr: int = 0,
    branch_delta: int = 0,
    patch_reg: int = -1,
    pc_align: int = 0,
    mem: bool = False,
    lit_delta: int = 0,
    lit_val: int = 0,
    arena_regs: list[tuple[int, int]] | None = None,
    mem_init: list[tuple[int, int]] | None = None,
) -> dict:
    xs = list(x) if x is not None else [(0x1000_0000_0000_0000 + i * 0x0101_0101) for i in range(31)]
    parts = [str(len(words))]
    parts.extend(f"{w:08x}" for w in words)
    parts.extend([str(branch_delta), str(patch_reg), str(pc_align)])
    parts.extend([f"{nzcv & 0xF:x}", f"{sp:x}", f"{tpidr:x}", f"{fpcr:x}", f"{fpsr:x}"])
    parts.extend(f"{val:x}" for val in xs)
    if v is not None:
        assert len(v) == 32
        parts.append("V")
        parts.extend(f"{val:x}" for val in v)
    if mem:
        ar = arena_regs or []
        mi = mem_init or []
        parts.extend(["M", str(lit_delta), f"{lit_val:x}", str(len(ar))])
        for reg_idx, off in ar:
            parts.extend([str(reg_idx), str(off)])
        parts.append(str(len(mi)))
        for off, bval in mi:
            parts.extend([str(off), f"{bval & 0xFF:x}"])
    payload = " ".join(parts) + "\n"
    res = subprocess.run([str(NATIVE_BIN)], input=payload, text=True, capture_output=True, check=True)
    toks = res.stdout.strip().split()
    pos = 38
    assert len(toks) >= pos, f"expected >=38 tokens, got {len(toks)}: {res.stdout!r}"
    out = {
        "pc_in": int(toks[0], 16),
        "nzcv": int(toks[1], 16),
        "pc_out": int(toks[2], 16),
        "sp": int(toks[3], 16),
        "tpidr": int(toks[4], 16),
        "fpcr": int(toks[5], 16),
        "fpsr": int(toks[6], 16),
        "x": [int(toks[7 + i], 16) for i in range(31)],
    }
    if v is not None:
        assert len(toks) >= pos + 33 and toks[pos] == "V", f"expected V section at {pos}, got: {res.stdout!r}"
        out["v"] = [int(toks[pos + 1 + i], 16) for i in range(32)]
        pos += 33
    if mem:
        assert len(toks) >= pos + 4 and toks[pos] == "M", f"expected M suffix at {pos}, got: {res.stdout!r}"
        out["arena_base"] = int(toks[pos + 1], 16)
        out["dczid"] = int(toks[pos + 2], 16)
        n_diff = int(toks[pos + 3], 10)
        assert len(toks) == pos + 4 + 2 * n_diff, f"bad diff count {n_diff} in {res.stdout!r}"
        out["mem_diff"] = [
            (int(toks[pos + 4 + 2 * i], 10), int(toks[pos + 5 + 2 * i], 16)) for i in range(n_diff)
        ]
    else:
        assert len(toks) == pos, f"expected {pos} tokens, got {len(toks)}: {res.stdout!r}"
    return out


class TestNativeExec(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        compile_native_exec()

    def test_zero_reserved_gpr_sp_nzcv_tpidr_fpcr_fpsr_preservation(self) -> None:
        # NOP (0xd503201f) preserves all 31 GPRs, unaligned SP, NZCV, TPIDR_EL0, FPCR, FPSR, and advances PC by 4.
        xs = [(0xCAFE_0000_0000_0000 ^ (i * 0x0123_4567_89AB_CDEF)) & MASK64 for i in range(31)]
        out = run_native_one(
            [0xD503201F],
            x=xs,
            sp=0xDEAD_BEEF_1234_5679,
            nzcv=0xA,
            tpidr=0xABCD_EF01_2345_6789,
            fpcr=0x07C0_0000,
            fpsr=0x0800_009F,
        )
        self.assertEqual(out["x"], xs)
        self.assertEqual(out["sp"], 0xDEAD_BEEF_1234_5679)
        self.assertEqual(out["nzcv"], 0xA)
        self.assertEqual(out["tpidr"], 0xABCD_EF01_2345_6789)
        self.assertEqual(out["fpcr"], 0x07C0_0000)
        self.assertEqual(out["fpsr"], 0x0800_009F)
        self.assertEqual(out["pc_out"], out["pc_in"] + 4)

    def test_adr_and_adrp_with_nonzero_pc_align(self) -> None:
        # ADR X0, #+256: op=0, immlo=0, 10000, immhi=64 (256 >> 2), Rd=0 -> 0x10000800
        out_adr = run_native_one([0x10000800], pc_align=0x124)
        self.assertEqual(out_adr["pc_in"] & 0xFFF, 0x124)
        self.assertEqual(out_adr["x"][0], out_adr["pc_in"] + 256)
        self.assertEqual(out_adr["pc_out"], out_adr["pc_in"] + 4)

        # ADRP X1, page+2: op=1, immlo=2, 10000, immhi=0, Rd=1 -> 0xd0000001
        out_adrp = run_native_one([0xD0000001], pc_align=0xFFC)
        self.assertEqual(out_adrp["pc_in"] & 0xFFF, 0xFFC)
        self.assertEqual(out_adrp["x"][1], (out_adrp["pc_in"] & ~0xFFF) + 2 * 4096)
        self.assertEqual(out_adrp["pc_out"], out_adrp["pc_in"] + 4)

    def test_el0_system_nzcv_tpidr_fpcr_fpsr_hints_barriers(self) -> None:
        # MRS X2, NZCV (0xd53b4202)
        out = run_native_one([0xD53B4202], nzcv=0xD)
        self.assertEqual(out["x"][2], 0xD << 28)
        self.assertEqual(out["nzcv"], 0xD)

        # MSR NZCV, X3 (0xd51b4203)
        xs = [0] * 31
        xs[3] = 0x5 << 28
        out = run_native_one([0xD51B4203], x=xs, nzcv=0xA)
        self.assertEqual(out["nzcv"], 0x5)

        # MRS/MSR FPCR (0xd53b4406 / 0xd51b4407) with RES0 masking (omitting bit 13 FEAT_EBF16)
        xs[7] = 0x0580_0000 | 0xDEAD_BEEF_F800_DFF8
        out = run_native_one([0xD51B4407, 0xD53B4406], x=xs)
        self.assertEqual(out["fpcr"], 0x0580_0000)
        self.assertEqual(out["x"][6], 0x0580_0000)

        # MRS/MSR FPSR (0xd53b4428 / 0xd51b4429) with RES0 masking (excluding AArch32 NZCV [31:28])
        xs[9] = 0xFFFF_FFFF_0FFF_FFFF
        out = run_native_one([0xD51B4429, 0xD53B4428], x=xs)
        self.assertEqual(out["fpsr"], 0x0800_009F)
        self.assertEqual(out["x"][8], 0x0800_009F)

        # MRS X4, TPIDR_EL0 (0xd53bd044) & MSR TPIDR_EL0, X5 (0xd51bd045)
        xs[5] = 0xFEDC_BA98_7654_3210
        out = run_native_one([0xD53BD044, 0xD51BD045], x=xs, tpidr=0x1111_2222_3333_4444)
        self.assertEqual(out["x"][4], 0x1111_2222_3333_4444)
        self.assertEqual(out["tpidr"], 0xFEDC_BA98_7654_3210)
        self.assertEqual(out["pc_out"], out["pc_in"] + 8)

        # YIELD (0xd503203f), SEV (0xd503209f), SEVL (0xd50320bf), DMB SY (0xd5033fbf), ISB (0xd5033fdf)
        out = run_native_one([0xD503203F, 0xD503209F, 0xD50320BF, 0xD5033FBF, 0xD5033FDF])
        self.assertEqual(out["pc_out"], out["pc_in"] + 20)

    def test_direct_branches_forward_backward_taken_not_taken(self) -> None:
        # B #+64 (imm26 = 16 -> 0x14000010)
        out = run_native_one([0x14000010], branch_delta=64)
        self.assertEqual(out["pc_out"], out["pc_in"] + 64)

        # BL #-32 (imm26 = -8 & 0x3ffffff = 0x3fffff8 -> 0x97fffff8)
        out = run_native_one([0x97FFFFF8], branch_delta=-32)
        self.assertEqual(out["pc_out"], out["pc_in"] - 32)
        self.assertEqual(out["x"][30], out["pc_in"] + 4)

        # B.EQ #+16 (imm19 = 4, cond=0 -> 0x54000080): taken when Z=1, not-taken when Z=0
        out_t = run_native_one([0x54000080], nzcv=0b0100, branch_delta=16)
        self.assertEqual(out_t["pc_out"], out_t["pc_in"] + 16)
        out_nt = run_native_one([0x54000080], nzcv=0b0000, branch_delta=16)
        self.assertEqual(out_nt["pc_out"], out_nt["pc_in"] + 4)

        # CBZ X1, #-4 (imm19 = -1 -> 0xb4ffffe1): taken when X1==0
        xs = [0] * 31
        out_t = run_native_one([0xB4FFFFE1], x=xs, branch_delta=-4)
        self.assertEqual(out_t["pc_out"], out_t["pc_in"] - 4)
        xs[1] = 1
        out_nt = run_native_one([0xB4FFFFE1], x=xs, branch_delta=-4)
        self.assertEqual(out_nt["pc_out"], out_nt["pc_in"] + 4)

        # TBNZ X2, #63, #+1024 (b5=1, 011011, op=1, b40=31, imm14=256, rt=2 -> 0xb7f82002)
        xs[2] = 1 << 63
        out_t = run_native_one([0xB7F82002], x=xs, branch_delta=1024)
        self.assertEqual(out_t["pc_out"], out_t["pc_in"] + 1024)
        xs[2] = (1 << 63) - 1
        out_nt = run_native_one([0xB7F82002], x=xs, branch_delta=1024)
        self.assertEqual(out_nt["pc_out"], out_nt["pc_in"] + 4)

    def test_indirect_register_branches_including_blr_x30_and_br_x0(self) -> None:
        # BR X0 (0xd61f0000) to code_start + 128
        out_br0 = run_native_one([0xD61F0000], branch_delta=128, patch_reg=0)
        self.assertEqual(out_br0["pc_out"], out_br0["pc_in"] + 128)
        self.assertEqual(out_br0["x"][0], out_br0["pc_in"] + 128)

        # BLR X30 (0xd63f03c0) to code_start - 64: reads old X30 before writing X30 = pc_in + 4
        out_blr30 = run_native_one([0xD63F03C0], branch_delta=-64, patch_reg=30)
        self.assertEqual(out_blr30["pc_out"], out_blr30["pc_in"] - 64)
        self.assertEqual(out_blr30["x"][30], out_blr30["pc_in"] + 4)

        # RET (X30) (0xd65f03c0) to code_start + 256
        out_ret = run_native_one([0xD65F03C0], branch_delta=256, patch_reg=30)
        self.assertEqual(out_ret["pc_out"], out_ret["pc_in"] + 256)
        self.assertEqual(out_ret["x"][30], out_ret["pc_in"] + 256)

    def test_branch_delta_extreme_bounds_rejected_cleanly(self) -> None:
        # Extreme int64 branch_delta must be rejected with exit 2 (no signed overflow UB).
        parts = ["1", "d503201f", str((1 << 62) & ~3), "-1", "0", "0", "0", "0", "0", "0"]
        parts.extend(["0"] * 31)
        payload = " ".join(parts) + "\n"
        res = subprocess.run([str(NATIVE_BIN)], input=payload, text=True, capture_output=True)
        self.assertEqual(res.returncode, 2)
        self.assertIn("out of JIT region bounds", res.stderr)

    def test_malformed_single_token_input_line_rejected(self) -> None:
        # Blank/whitespace-only lines are ignored cleanly.
        blank = subprocess.run([str(NATIVE_BIN)], input="   \n\t\r\n", text=True, capture_output=True)
        self.assertEqual(blank.returncode, 0, f"stderr={blank.stderr!r}")
        self.assertEqual(blank.stdout, "")

        # Single-token malformed lines must exit 2 instead of being skipped as blank lines.
        for bad_line in ("abc\n", "1x\n", "99999999999999999999999\n"):
            with self.subTest(bad_line=bad_line):
                res = subprocess.run([str(NATIVE_BIN)], input=bad_line, text=True, capture_output=True)
                self.assertEqual(res.returncode, 2, f"stderr={res.stderr!r}")
                self.assertIn("invalid instruction count token", res.stderr)

    def test_fatal_signal_handler_unmapped_sp_and_garbage_tpidr(self) -> None:
        # UDF #0 (0x00000000) triggers SIGILL (4) while JIT holds unmapped SP and garbage TPIDR_EL0.
        # Must run on sigaltstack with TLS-free raw syscalls, exit 128+4=132, and print case 0.
        for sp_val, tpidr_val in ((0xDEAD_BEEF_1234_5679, 0x1234), (0, 0)):
            with self.subTest(sp=hex(sp_val), tpidr=hex(tpidr_val)):
                parts = [
                    "1",
                    "00000000",
                    "0",
                    "-1",
                    "0",
                    "0",
                    f"{sp_val:x}",
                    f"{tpidr_val:x}",
                    "0",
                    "0",
                ]
                parts.extend(["0"] * 31)
                payload = " ".join(parts) + "\n"
                res = subprocess.run([str(NATIVE_BIN)], input=payload, text=True, capture_output=True)
                self.assertEqual(
                    res.returncode,
                    132,
                    f"expected exit 132 (128+SIGILL), got {res.returncode}; stderr={res.stderr!r}",
                )
                self.assertIn("native_exec: fatal signal 4 on case 0", res.stderr)

    def test_run_native_batch_surfaces_crash_stderr(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from corpus import RegState, TestCase
        from run import ensure_native_exec, run_native_batch

        ensure_native_exec()
        case = TestCase(
            name="udf_crash",
            enc_class="perm_undef",
            desc="UDF #0 crash stderr propagation check",
            words=[0x00000000],
            pre=RegState(
                flags=0,
                pc=0,
                sp=0xDEAD_BEEF_1234_5679,
                tpidr_el0=0x1234,
                x=[0] * 31,
            ),
        )
        with self.assertRaises(RuntimeError) as ctx:
            run_native_batch([case])
        msg = str(ctx.exception)
        self.assertIn("132", msg)
        self.assertIn("native_exec: fatal signal 4 on case 0", msg)

    def test_filter_valid_xml_drops_only_sigill_and_reraises_other_errors(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from corpus import RegState, TestCase
        from run import (
            NativeExecError,
            NativeUnsupportedInstructionError,
            _filter_valid_xml,
            ensure_native_exec,
            run_native_batch,
        )

        ensure_native_exec()

        def make_case(name: str, word: int, x0: int = 0) -> TestCase:
            xs = [0] * 31
            xs[0] = x0
            return TestCase(
                name=name,
                enc_class="test",
                desc=name,
                words=[word],
                pre=RegState(flags=0, pc=0, sp=0xDEAD_BEEF_1234_5679, tpidr_el0=0x1234, x=xs),
            )

        nop_a = make_case("nop_a", 0xD503201F)
        udf_bad = make_case("udf_bad", 0x00000000)  # UDF #0 -> SIGILL (signal 4)
        nop_b = make_case("nop_b", 0xD503201F)
        null_load = make_case("null_load", 0xF9400001, x0=0)  # LDR X1, [X0] -> SIGSEGV (signal 11)

        self.assertEqual(_filter_valid_xml([]), [])

        with self.assertRaises(NativeUnsupportedInstructionError):
            run_native_batch([udf_bad])

        # SIGILL vectors are isolated and dropped while valid neighbors survive.
        kept = _filter_valid_xml([nop_a, udf_bad, nop_b])
        self.assertEqual([c.name for c in kept], ["nop_a", "nop_b"])

        # Real SIGSEGV from native_exec must propagate (not be swallowed as unsupported silicon).
        with self.assertRaises(NativeExecError) as segv_ctx:
            _filter_valid_xml([nop_a, null_load, nop_b])
        self.assertNotIsInstance(segv_ctx.exception, NativeUnsupportedInstructionError)
        self.assertIn("fatal signal 11", str(segv_ctx.exception))

        # Protocol/framing errors from _exec_native raise NativeExecError (not SIGILL) and propagate loudly.
        from unittest import mock

        bad_stdout = subprocess.CompletedProcess(
            args=[str(NATIVE_BIN)], returncode=0, stdout="deadbeef\n", stderr=""
        )
        with mock.patch("run.subprocess.run", return_value=bad_stdout):
            with self.assertRaises(NativeExecError) as proto_ctx:
                _filter_valid_xml([nop_a, nop_b])
        self.assertNotIsInstance(proto_ctx.exception, NativeUnsupportedInstructionError)
        self.assertIn("Expected 2 native outputs, got 1", str(proto_ctx.exception))

        # Generic runner RuntimeError must also propagate loudly.
        def failing_protocol(_batch: list[TestCase]):
            raise RuntimeError("runner transport failure")

        with self.assertRaisesRegex(RuntimeError, "runner transport failure"):
            _filter_valid_xml([nop_a, nop_b], run_batch=failing_protocol)

    def test_scratch_arena_load_store_sp_and_diff(self) -> None:
        # STR X1, [X0, #3] (unaligned via STUR X1, [X0, #3] -> 0xf8003001)
        # followed by LDR X2, [X0, #3] (LDUR X2, [X0, #3] -> 0xf8403002)
        xs = [0] * 31
        xs[1] = 0x1122_3344_5566_7788
        out = run_native_one(
            [0xF8003001, 0xF8403002],
            x=xs,
            mem=True,
            arena_regs=[(0, 256)],
        )
        self.assertEqual(out["arena_base"] & 0xFFF, 0)
        self.assertEqual(out["x"][0], out["arena_base"] + 256)
        self.assertEqual(out["x"][2], 0x1122_3344_5566_7788)
        expected_bytes = [(259 + i, (0x1122_3344_5566_7788 >> (8 * i)) & 0xFF) for i in range(8)]
        # Filter out any byte that happened to match init pattern
        expected_diff = [
            (off, val) for off, val in expected_bytes if val != ((off * 37 + 165) & 0xFF)
        ]
        self.assertEqual(out["mem_diff"], expected_diff)

        # STP X1, X2, [SP, #-16]! (0xa9bf0be1) with SP bound to arena_base + 512
        xs[1] = 0x0102_0304_0506_0708
        xs[2] = 0xF1F2_F3F4_F5F6_F7F8
        out_sp = run_native_one(
            [0xA9BF0BE1],
            x=xs,
            mem=True,
            arena_regs=[(31, 512)],
        )
        self.assertEqual(out_sp["sp"], out_sp["arena_base"] + 496)
        diff_map = dict(out_sp["mem_diff"])
        self.assertEqual(diff_map[496], 0x08)
        self.assertEqual(diff_map[503], 0x01)
        self.assertEqual(diff_map[504], 0xF8)
        self.assertEqual(diff_map[511], 0xF1)

    def test_scratch_arena_exclusives_lse_literal_and_dc_zva(self) -> None:
        # 1. Standalone STXR X2, X1, [X0] (0xc8027c01) must fail (W2=1, mem_diff=[]) due to CLREX in trampoline.
        xs = [0] * 31
        xs[1] = 0xAABB_CCDD_EEFF_0011
        out_fail = run_native_one([0xC8027C01], x=xs, mem=True, arena_regs=[(0, 128)])
        self.assertEqual(out_fail["x"][2], 1)
        self.assertEqual(out_fail["mem_diff"], [])

        # 2. LDXR X3, [X0] (0xc85f7c03); STXR W2, X1, [X0] (0xc8027c01); CBNZ W2, .-8 (0x35ffffc2) succeeds (W2=0)
        out_ok = run_native_one(
            [0xC85F7C03, 0xC8027C01, 0x35FFFFC2],
            x=xs,
            mem=True,
            arena_regs=[(0, 128)],
            mem_init=[(128 + i, i + 1) for i in range(8)],
        )
        self.assertEqual(out_ok["x"][3], 0x0807_0605_0403_0201)
        self.assertEqual(out_ok["x"][2], 0)
        self.assertEqual(len(out_ok["mem_diff"]), 8)

        # 3. LDXR + CLREX (0xd5033f5f) + STXR fails (W2=1, mem_diff=[])
        out_clrex = run_native_one(
            [0xC85F7C03, 0xD5033F5F, 0xC8027C01],
            x=xs,
            mem=True,
            arena_regs=[(0, 128)],
        )
        self.assertEqual(out_clrex["x"][2], 1)
        self.assertEqual(out_clrex["mem_diff"], [])

        # 4. LDR X4, .+64 (0x58000204) reads 64-bit literal from JIT code region
        out_lit = run_native_one(
            [0x58000204],
            mem=True,
            lit_delta=64,
            lit_val=0x0123_4567_89AB_CDEF,
        )
        self.assertEqual(out_lit["x"][4], 0x0123_4567_89AB_CDEF)
        self.assertEqual(out_lit["mem_diff"], [])

        # 5. DC ZVA X0 (0xd50b7420) zeroes exact aligned host DCZID_EL0 block inside scratch arena
        out_zva = run_native_one(
            [0xD50B7420],
            mem=True,
            arena_regs=[(0, 256 + 13)],
        )
        bs = min(out_zva["dczid"] & 0xF, 9)
        block_bytes = 4 << bs
        aligned_off = ((256 + 13) // block_bytes) * block_bytes
        expected_zva = [
            (off, 0)
            for off in range(aligned_off, aligned_off + block_bytes)
            if ((off * 37 + 165) & 0xFF) != 0
        ]
        self.assertEqual(out_zva["mem_diff"], expected_zva)

    def test_v0_to_v31_128bit_preservation_without_clobbering_d0_d1_or_gprs(self) -> None:
        # NOP preserves all 32 128-bit V0..V31 (including V0/V1 upper+lower 64 bits!),
        # all 31 GPRs X0..X30, unaligned SP, NZCV, TPIDR_EL0, FPCR, and FPSR simultaneously.
        xs = [(0xCAFE_0000_0000_0000 ^ (i * 0x0123_4567_89AB_CDEF)) & MASK64 for i in range(31)]
        vs = [
            (((0xF00D_0000_0000_0000 + i * 0x1111_2222_3333_4444) & MASK64) << 64)
            | ((0xBEEF_0000_0000_0000 + i * 0x5555_6666_7777_8888) & MASK64)
            for i in range(32)
        ]
        out = run_native_one(
            [0xD503201F],
            x=xs,
            v=vs,
            sp=0xDEAD_BEEF_1234_5679,
            nzcv=0xB,
            tpidr=0xABCD_EF01_2345_6789,
            fpcr=0x07C0_0000,
            fpsr=0x0800_009F,
        )
        self.assertEqual(out["x"], xs)
        self.assertEqual(out["v"], vs)
        self.assertEqual(out["sp"], 0xDEAD_BEEF_1234_5679)
        self.assertEqual(out["nzcv"], 0xB)
        self.assertEqual(out["tpidr"], 0xABCD_EF01_2345_6789)
        self.assertEqual(out["fpcr"], 0x07C0_0000)
        self.assertEqual(out["fpsr"], 0x0800_009F)
        self.assertEqual(out["pc_out"], out["pc_in"] + 4)

    def test_fp_scalar_advsimd_vec_and_128bit_literal_load(self) -> None:
        # 1. FADD D0, D1, D2 (0x1e622820): 1.5 (0x3ff8000000000000) + 2.25 (0x4002000000000000) = 3.75 (0x400e000000000000)
        #    Also check V0 upper 64 bits get zeroed by scalar write, while V1..V31 remain intact.
        vs = [0] * 32
        vs[0] = (0xAAAA_BBBB_CCCC_DDDD << 64) | 0x1111_2222_3333_4444
        vs[1] = (0xDEAD_BEEF_CAFE_BABE << 64) | 0x3FF8_0000_0000_0000
        vs[2] = (0x1234_5678_9ABC_DEF0 << 64) | 0x4002_0000_0000_0000
        out = run_native_one([0x1E622820], v=vs)
        self.assertEqual(out["v"][0], 0x400E_0000_0000_0000)
        self.assertEqual(out["v"][1], vs[1])
        self.assertEqual(out["v"][2], vs[2])
        self.assertEqual(out["fpsr"], 0)

        # 2. LDR Q3, .+64 (0x9c000203): loads full 128-bit literal into V3
        lit128 = (0x0123_4567_89AB_CDEF << 64) | 0xFEDC_BA98_7654_3210
        out_lit = run_native_one([0x9C000203], v=[0] * 32, mem=True, lit_delta=64, lit_val=lit128)
        self.assertEqual(out_lit["v"][3], lit128)
        self.assertEqual(out_lit["mem_diff"], [])

    def test_scratch_arena_guard_page_traps_oob(self) -> None:
        # Upper OOB access at arena_base + 4096 (LDUR X1, [X0, #0] = 0xf8400001) hits upper PROT_NONE guard page -> SIGSEGV (139).
        parts_hi = ["1", "f8400001", "0", "-1", "0", "0", "0", "0", "0", "0"]
        parts_hi.extend(["0"] * 31)
        parts_hi.extend(["M", "0", "0", "1", "0", "4096", "0"])
        res_hi = subprocess.run(
            [str(NATIVE_BIN)], input=" ".join(parts_hi) + "\n", text=True, capture_output=True
        )
        self.assertEqual(res_hi.returncode, 128 + 11, f"stderr={res_hi.stderr!r}")
        self.assertIn("native_exec: fatal signal 11 on case 0", res_hi.stderr)

        # On 4 KiB page hosts, LDUR X1, [X0, #-8] (0xf85f8001) with X0 = arena_base + 0 hits lower PROT_NONE guard page -> SIGSEGV (139).
        if os.sysconf("SC_PAGESIZE") == 4096:
            parts = ["1", "f85f8001", "0", "-1", "0", "0", "0", "0", "0", "0"]
            parts.extend(["0"] * 31)
            parts.extend(["M", "0", "0", "1", "0", "0", "0"])
            payload = " ".join(parts) + "\n"
            res = subprocess.run([str(NATIVE_BIN)], input=payload, text=True, capture_output=True)
            self.assertEqual(res.returncode, 128 + 11, f"stderr={res.stderr!r}")
            self.assertIn("native_exec: fatal signal 11 on case 0", res.stderr)

    def test_scratch_arena_bounds_enforced_across_4k_16k_and_64k_pages(self) -> None:
        host_page_sz = os.sysconf("SC_PAGESIZE")

        def build_mem_payload(word_hex: str, reg0_off: int, x1_hex: str = "1122334455667788") -> str:
            xs = ["0"] * 31
            xs[1] = x1_hex
            parts = ["1", word_hex, "0", "-1", "0", "0", "0", "0", "0", "0"]
            parts.extend(xs)
            parts.extend(["M", "0", "0", "1", "0", str(reg0_off), "0"])
            return " ".join(parts) + "\n"

        for sim_page_sz in (4096, 16384, 65536):
            if sim_page_sz < host_page_sz:
                continue
            env = os.environ.copy()
            env["NATIVE_EXEC_SCRATCH_PAGE_SIZE"] = str(sim_page_sz)

            with self.subTest(page_sz=sim_page_sz, kind="valid_top_edge"):
                # STR X1, [X0] (0xf9000001) at offset 4088 writes bytes [4088..4095] cleanly.
                payload = build_mem_payload("f9000001", 4088, "0123456789abcdef")
                res = subprocess.run([str(NATIVE_BIN)], input=payload, env=env, text=True, capture_output=True)
                self.assertEqual(res.returncode, 0, f"stderr={res.stderr!r}")
                toks = res.stdout.strip().split()
                self.assertEqual(toks[38], "M")
                arena_base = int(toks[39], 16)
                self.assertEqual(arena_base & 0xFFF, 0)
                n_diff = int(toks[41], 10)
                diff = {
                    int(toks[42 + 2 * i], 10): int(toks[43 + 2 * i], 16)
                    for i in range(n_diff)
                }
                for i in range(8):
                    exp_b = (0x0123456789ABCDEF >> (8 * i)) & 0xFF
                    init_b = ((4088 + i) * 37 + 165) & 0xFF
                    if exp_b != init_b:
                        self.assertEqual(diff.get(4088 + i), exp_b)

            with self.subTest(page_sz=sim_page_sz, kind="upper_oob_at_4096"):
                # STR X1, [X0] at offset 4096 must immediately hit upper PROT_NONE guard page.
                payload = build_mem_payload("f9000001", 4096)
                res = subprocess.run([str(NATIVE_BIN)], input=payload, env=env, text=True, capture_output=True)
                self.assertEqual(res.returncode, 128 + 11, f"stderr={res.stderr!r}")
                self.assertIn("native_exec: fatal signal 11 on case 0", res.stderr)

            with self.subTest(page_sz=sim_page_sz, kind="upper_straddle_at_4092"):
                # STUR X1, [X0, #0] (0xf8000001) at offset 4092 straddles 4096 -> SIGSEGV.
                payload = build_mem_payload("f8000001", 4092)
                res = subprocess.run([str(NATIVE_BIN)], input=payload, env=env, text=True, capture_output=True)
                self.assertEqual(res.returncode, 128 + 11, f"stderr={res.stderr!r}")
                self.assertIn("native_exec: fatal signal 11 on case 0", res.stderr)

            for store_kind, word_hex in (("lower_oob_nonzero", "f81f8001"), ("lower_oob_zero", "f81f801f")):
                with self.subTest(page_sz=sim_page_sz, kind=store_kind):
                    # STUR X1/XZR, [X0, #-8] at offset 0:
                    # - 4 KiB page: faults immediately on lower PROT_NONE guard page (SIGSEGV).
                    # - 16 KiB / 64 KiB page: caught by leading-padding canary check.
                    payload = build_mem_payload(word_hex, 0)
                    res = subprocess.run([str(NATIVE_BIN)], input=payload, env=env, text=True, capture_output=True)
                    if sim_page_sz == 4096:
                        self.assertEqual(res.returncode, 128 + 11, f"stderr={res.stderr!r}")
                        self.assertIn("native_exec: fatal signal 11 on case 0", res.stderr)
                    else:
                        self.assertNotEqual(res.returncode, 0, "expected padding write to fail")
                        self.assertEqual(res.stdout, "")
                        self.assertIn("scratch arena lower padding modified on case 0", res.stderr)
                        self.assertIn("-8", res.stderr)

        # Invalid NATIVE_EXEC_SCRATCH_PAGE_SIZE overrides must be rejected cleanly.
        for bad_val in ("12345", "-4096", "abc", "2048"):
            with self.subTest(bad_page_sz=bad_val):
                env = os.environ.copy()
                env["NATIVE_EXEC_SCRATCH_PAGE_SIZE"] = bad_val
                res = subprocess.run([str(NATIVE_BIN)], input="", env=env, text=True, capture_output=True)
                self.assertEqual(res.returncode, 2, f"stderr={res.stderr!r}")
                self.assertIn("NATIVE_EXEC_SCRATCH_PAGE_SIZE", res.stderr)


class TestDiffHarnessOrchestrator(unittest.TestCase):
    RUN_PY = HERE / "run.py"

    def test_xml_vectors_requires_at_least_one_silicon_valid_vector(self) -> None:
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from unittest.mock import patch

        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        import run

        # UDF #0 raises SIGILL, so the real silicon filter removes it.
        udf = run.TestCase("udf", "test", "UDF #0", [0], run.RegState(0, 0, 0, 0, [0] * 31))
        for vectors in ([], [udf]):
            with self.subTest(built=len(vectors)):
                stdout, stderr = StringIO(), StringIO()
                with (
                    patch.object(sys, "argv", ["run.py", "--quick", "--no-benchmark", "--xml-vectors"]),
                    patch.object(run, "build_xml_simd_cases", return_value=vectors),
                    redirect_stdout(stdout),
                    redirect_stderr(stderr),
                ):
                    status = run.main()
                self.assertNotEqual(status, 0, stdout.getvalue())
                self.assertIn("--xml-vectors", stderr.getvalue())
                self.assertIn("no silicon-valid", stderr.getvalue())
                self.assertIn(f"({len(vectors)} built)", stderr.getvalue())
                self.assertNotIn("XML simd_dp", stdout.getvalue())
                self.assertNotIn("PASS:", stdout.getvalue())

    def test_quick_mode_passes_end_to_end(self) -> None:
        res = subprocess.run(
            [sys.executable, str(self.RUN_PY), "--quick", "--shards", "0", "--jobs", "0"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
        nproc = os.cpu_count() or 4
        self.assertIn(f"Shards/Jobs : {min(nproc, 16)} / {nproc}", res.stdout)
        self.assertIn("Unfold.Int", res.stdout)
        self.assertIn("Unfold.Mem", res.stdout)
        self.assertIn("Unfold.FpSimd", res.stdout)
        self.assertIn("0 mismatches", res.stdout)
        self.assertIn("Steps/insn", res.stdout)
        self.assertIn("mem15", res.stdout)
        self.assertIn("fp12", res.stdout)
        self.assertIn("Baseline comparison:", res.stdout)

    def test_ci_mode_full_classes_1000_insn_and_inject_failure_gate(self) -> None:
        res = subprocess.run(
            [sys.executable, str(self.RUN_PY), "--ci"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
        nproc = os.cpu_count() or 4
        self.assertIn(f"Shards/Jobs : {min(nproc, 16)} / {nproc}", res.stdout)
        self.assertIn("25 Encoding Classes (Unfold.Int)", res.stdout)
        self.assertIn("18 Encoding Classes (Unfold.Mem)", res.stdout)
        self.assertIn("(Unfold.FpSimd)", res.stdout)
        self.assertIn("1000", res.stdout)
        self.assertIn("mem15", res.stdout)
        self.assertIn("fp12", res.stdout)
        self.assertIn("CI self-check: PASS", res.stdout)
        self.assertIn("mem check:", res.stdout)
        self.assertIn("fp check:", res.stdout)
        self.assertIn("PASS: 0 mismatches across all", res.stdout)

    def test_unfold_int_mem_and_fpsimd_shard_separation_and_diffsnap_order(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from run import DRIVER_ANTT, FPSIMD_DRIVER_ANTT, MEM_DRIVER_ANTT

        self.assertIn("from AArch64.Proofs.Unfold.Int use int", DRIVER_ANTT)
        self.assertNotIn("AArch64.Proofs.Unfold.Mem", DRIVER_ANTT)
        self.assertNotIn("AArch64.Proofs.Unfold.FpSimd", DRIVER_ANTT)

        self.assertIn("from AArch64.Proofs.Unfold.Mem use mem", MEM_DRIVER_ANTT)
        self.assertNotIn("AArch64.Proofs.Unfold.FpSimd", MEM_DRIVER_ANTT)

        self.assertIn("from AArch64.Proofs.Unfold.FpSimd use fpsimd", FPSIMD_DRIVER_ANTT)

        # Keep flags/pc/sp first in DiffSnap, followed by tpidr_el0, fpcr, fpsr, gpr, vec.
        snap_idx = DRIVER_ANTT.index("pub record DiffSnap")
        snap_block = DRIVER_ANTT[snap_idx : snap_idx + 260]
        self.assertIn("pub flags : Flags\n  pub pc : ℕ\n  pub sp : ℕ", snap_block)
        self.assertIn("pub vec : VecMap ℕ", snap_block)

    def test_fp_failure_injection_catches_corrupted_vreg_and_fpsr(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from corpus_fpsimd import detect_host_features
        from run import (
            ensure_native_exec,
            resolve_antt_binary,
            resolve_cache_dir,
            run_inject_fp_failure_gate,
        )

        antt_bin, lib_dir = resolve_antt_binary()
        cache_dir = resolve_cache_dir()
        ensure_native_exec()
        has_fp16 = detect_host_features()["fp16"]
        ok, msg = run_inject_fp_failure_gate(antt_bin, lib_dir, cache_dir, 0xA64_F919, has_fp16, 4, 4)
        self.assertTrue(ok, msg)
        self.assertIn("Injected 2 FP mismatches (V0/FPSR)", msg)

    def test_mem_failure_injection_catches_corrupted_arena_byte(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from run import (
            ensure_native_exec,
            resolve_antt_binary,
            resolve_cache_dir,
            run_inject_mem_failure_gate,
        )

        antt_bin, lib_dir = resolve_antt_binary()
        cache_dir = resolve_cache_dir()
        ensure_native_exec()
        ok, msg = run_inject_mem_failure_gate(antt_bin, lib_dir, cache_dir, 0xA64_5E18, 4, 4)
        self.assertTrue(ok, msg)
        self.assertIn("Injected 1 mem-byte mismatch", msg)

    def test_failure_injection_triggers_nf_dump_for_f5_and_f19_and_exits_1(self) -> None:
        res = subprocess.run(
            [sys.executable, str(self.RUN_PY), "--inject-failure"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(res.returncode, 1, f"expected exit 1, got {res.returncode}\n{res.stdout}\n{res.stderr}")
        combined = res.stdout + "\n" + res.stderr
        self.assertIn("Failing case IDs (2): t5, t19", combined)
        self.assertIn("antt nf --whole Run/NfFail.antt f5", combined)
        self.assertIn("antt nf --whole Run/NfFail.antt f19", combined)
        self.assertIn("diffOk", combined)
        self.assertIn("flags =", combined)

    def test_invalid_antt_bin_fails_loudly(self) -> None:
        env = os.environ.copy()
        env["ANTT_BIN"] = "/nonexistent/path/to/antt"
        res = subprocess.run(
            [sys.executable, str(self.RUN_PY), "--quick"],
            env=env,
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ANTT_BIN", res.stderr)

    def test_resolve_antt_binary_supports_bare_command_on_path(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from unittest import mock
        from run import resolve_antt_binary

        real_bin, real_lib = resolve_antt_binary()

        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            cmd_name = "antt-path-test"
            link_path = bin_dir / cmd_name
            link_path.symlink_to(real_bin)

            nonexec_name = "antt-nonexec-test"
            nonexec_path = bin_dir / nonexec_name
            nonexec_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            nonexec_path.chmod(0o644)

            path_with_tmp = f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"

            # Bare command name on PATH resolves cleanly.
            with mock.patch.dict(os.environ, {"ANTT_BIN": cmd_name, "PATH": path_with_tmp}):
                got_bin, got_lib = resolve_antt_binary()
            self.assertEqual(got_bin, real_bin)
            self.assertEqual(got_lib, real_lib)

            # Nonexistent bare command raises RuntimeError.
            with mock.patch.dict(
                os.environ, {"ANTT_BIN": "definitely_missing_antt_cmd_117", "PATH": path_with_tmp}
            ):
                with self.assertRaisesRegex(RuntimeError, "ANTT_BIN"):
                    resolve_antt_binary()

            # Empty ANTT_BIN raises RuntimeError.
            with mock.patch.dict(os.environ, {"ANTT_BIN": "", "PATH": path_with_tmp}):
                with self.assertRaisesRegex(RuntimeError, "ANTT_BIN"):
                    resolve_antt_binary()

            # Non-executable file on PATH raises RuntimeError.
            with mock.patch.dict(os.environ, {"ANTT_BIN": nonexec_name, "PATH": path_with_tmp}):
                with self.assertRaisesRegex(RuntimeError, "ANTT_BIN"):
                    resolve_antt_binary()

            # Path containing a directory separator does not fall back to PATH lookup.
            with mock.patch.dict(
                os.environ, {"ANTT_BIN": f"missing_dir/{cmd_name}", "PATH": path_with_tmp}
            ):
                with self.assertRaisesRegex(RuntimeError, "ANTT_BIN"):
                    resolve_antt_binary()

    def test_relative_antt_cache_dir_is_resolved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rel_cache = "rel-cache-dir"
            env = os.environ.copy()
            env["ANTT_CACHE_DIR"] = rel_cache
            res = subprocess.run(
                [sys.executable, str(self.RUN_PY), "--quick", "--no-benchmark"],
                cwd=tmp,
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
            expected_path = str((Path(tmp) / rel_cache).resolve())
            self.assertIn(expected_path, res.stdout)


class TestExtendedFuzzCorpus(unittest.TestCase):
    def test_int_and_mem_fuzz_corpora_are_deterministic_and_cover_all_classes(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from corpus import (
            ALL_EL0_CLASSES,
            ALL_MEM_CLASSES,
            build_int_fuzz_corpus,
            build_int_fuzz_snippets,
            build_mem_fuzz_corpus,
            build_mem_fuzz_snippets,
        )

        int_a = build_int_fuzz_corpus(count=100, seed=0x1234)
        int_b = build_int_fuzz_corpus(count=100, seed=0x1234)
        int_c = build_int_fuzz_corpus(count=100, seed=0x5678)
        self.assertEqual(len(int_a), 100)
        self.assertEqual([c.words for c in int_a], [c.words for c in int_b])
        self.assertEqual([c.pre.x for c in int_a], [c.pre.x for c in int_b])
        self.assertNotEqual([c.words for c in int_a], [c.words for c in int_c])
        self.assertEqual({c.enc_class for c in int_a}, set(ALL_EL0_CLASSES))

        mem_a = build_mem_fuzz_corpus(count=80, seed=0x1234)
        mem_b = build_mem_fuzz_corpus(count=80, seed=0x1234)
        mem_c = build_mem_fuzz_corpus(count=80, seed=0x5678)
        self.assertEqual(len(mem_a), 80)
        self.assertEqual([c.words for c in mem_a], [c.words for c in mem_b])
        self.assertNotEqual([c.words for c in mem_a], [c.words for c in mem_c])
        self.assertEqual({c.enc_class for c in mem_a}, set(ALL_MEM_CLASSES))

        int_snips_a = build_int_fuzz_snippets(count=4, seed=0x1234)
        int_snips_b = build_int_fuzz_snippets(count=4, seed=0x1234)
        self.assertEqual(len(int_snips_a), 4)
        self.assertEqual([c.words for c in int_snips_a], [c.words for c in int_snips_b])
        self.assertTrue(all(len(c.words) >= 8 for c in int_snips_a))

        mem_snips_a = build_mem_fuzz_snippets(count=4, seed=0x1234)
        mem_snips_b = build_mem_fuzz_snippets(count=4, seed=0x1234)
        self.assertEqual(len(mem_snips_a), 4)
        self.assertEqual([c.words for c in mem_snips_a], [c.words for c in mem_snips_b])
        self.assertTrue(all(c.uses_mem and len(c.words) >= 8 for c in mem_snips_a))

    def test_fpsimd_fuzz_corpora_and_snippets_are_deterministic_and_cover_all_classes(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from corpus_fpsimd import (
            ALL_FPSIMD_DP_CLASSES,
            ALL_FPSIMD_MEM_CLASSES,
            FP16_ONLY_CLASSES,
            build_fpsimd_fuzz_corpus,
            build_fpsimd_fuzz_snippets,
            build_fpsimd_mem_fuzz_corpus,
            detect_host_features,
        )

        has_fp16 = detect_host_features()["fp16"]
        expected_dp = set(ALL_FPSIMD_DP_CLASSES) - (set() if has_fp16 else set(FP16_ONLY_CLASSES))

        dp_a = build_fpsimd_fuzz_corpus(count=100, seed=0x2222, has_fp16=has_fp16)
        dp_b = build_fpsimd_fuzz_corpus(count=100, seed=0x2222, has_fp16=has_fp16)
        dp_c = build_fpsimd_fuzz_corpus(count=100, seed=0x3333, has_fp16=has_fp16)
        self.assertEqual(len(dp_a), 100)
        self.assertEqual([c.words for c in dp_a], [c.words for c in dp_b])
        self.assertEqual([c.pre.v for c in dp_a], [c.pre.v for c in dp_b])
        self.assertNotEqual([c.words for c in dp_a], [c.words for c in dp_c])
        self.assertEqual({c.enc_class for c in dp_a}, expected_dp)

        # Also verify has_fp16=False omits FP16-only classes cleanly
        dp_no16 = build_fpsimd_fuzz_corpus(count=60, seed=0x2222, has_fp16=False)
        self.assertEqual({c.enc_class for c in dp_no16}, set(ALL_FPSIMD_DP_CLASSES) - set(FP16_ONLY_CLASSES))

        fm_a = build_fpsimd_mem_fuzz_corpus(count=50, seed=0x2222)
        fm_b = build_fpsimd_mem_fuzz_corpus(count=50, seed=0x2222)
        fm_c = build_fpsimd_mem_fuzz_corpus(count=50, seed=0x3333)
        self.assertEqual(len(fm_a), 50)
        self.assertEqual([c.words for c in fm_a], [c.words for c in fm_b])
        self.assertNotEqual([c.words for c in fm_a], [c.words for c in fm_c])
        self.assertEqual({c.enc_class for c in fm_a}, set(ALL_FPSIMD_MEM_CLASSES))

        snips_a = build_fpsimd_fuzz_snippets(count=4, seed=0x2222, has_fp16=has_fp16)
        snips_b = build_fpsimd_fuzz_snippets(count=4, seed=0x2222, has_fp16=has_fp16)
        self.assertEqual(len(snips_a), 4)
        self.assertEqual([c.words for c in snips_a], [c.words for c in snips_b])
        self.assertTrue(all(c.uses_fp and c.uses_mem and len(c.words) >= 8 for c in snips_a))

    def test_partition_fuzz_counts_and_cli_chunked_fuzz_mode(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from run import DEFAULT_NIGHTLY_SNIPPETS, DEFAULT_NIGHTLY_VECTORS, partition_fuzz_counts

        self.assertGreaterEqual(DEFAULT_NIGHTLY_VECTORS, 25_000)
        self.assertLessEqual(DEFAULT_NIGHTLY_VECTORS, 50_000)
        self.assertGreaterEqual(DEFAULT_NIGHTLY_SNIPPETS, 3)

        for total in (4, 17, 120, DEFAULT_NIGHTLY_VECTORS, 50_000):
            counts = partition_fuzz_counts(total)
            self.assertEqual(sum(counts), total)
            self.assertTrue(all(n >= 1 for n in counts), f"expected non-zero split for {total}: {counts}")

        res = subprocess.run(
            [
                sys.executable,
                str(HERE / "run.py"),
                "--fuzz-vectors",
                "120",
                "--fuzz-snippets",
                "6",
                "--chunk-size",
                "25",
                "--seed",
                "0xBEEF",
            ],
            text=True,
            capture_output=True,
        )
        self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
        self.assertIn("Unfold.Int", res.stdout)
        self.assertIn("Unfold.Mem", res.stdout)
        self.assertIn("Unfold.FpSimd", res.stdout)
        # 120 vectors splits into (61 int, 30 mem, 21 fp_dp, 8 fp_mem); with --chunk-size 25
        # that requires 3 chunks for int and 2 chunks for mem.
        self.assertRegex(res.stdout, r"Fuzz Int\s+: 61 vectors .*\(3 chunks, Unfold\.Int\)")
        self.assertRegex(res.stdout, r"Fuzz Mem\s+: 30 vectors .*\(2 chunks, Unfold\.Mem\)")
        self.assertIn("120 fuzz vectors", res.stdout)
        self.assertIn("generator groups:", res.stdout)
        self.assertIn("6 randomized multi-instruction snippets", res.stdout)
        self.assertIn("0 mismatches", res.stdout)

    def test_advsimd_fuzz_opcode_diversity_and_cache_maint_fuzz_ops(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        import random
        from corpus import _rand_mem_case_for_class
        from corpus_fpsimd import (
            FP16_ONLY_CLASSES,
            _rand_fpsimd_dp_word,
            _template_opcode_key,
            detect_host_features,
        )

        has_fp16 = detect_host_features()["fp16"]
        rng = random.Random(0xA64_D17E)

        min_forms_by_class = {
            "asimdsame": 50,
            "asimdsamefp16": 20,
            "asimdmisc": 50,
            "asimdmiscfp16": 5,
            "asimdshf": 5,
            "asimddiff": 5,
            "asimdelem": 5,
            "asisdsame": 25,
            "asisdsamefp16": 6,
            "asisdmisc": 25,
            "asisdshf": 5,
            "asisdmiscfp16": 5,
            "asimdimm": 5,
            "asimdall": 5,
            "asisdelem": 5,
            "asisdpair": 5,
            "asisddiff": 3,
        }
        for enc_class, min_forms in min_forms_by_class.items():
            if not has_fp16 and enc_class in FP16_ONLY_CLASSES:
                continue
            words = [_rand_fpsimd_dp_word(rng, enc_class, has_fp16=has_fp16) for _ in range(150)]
            opcodes = {_template_opcode_key(enc_class, w) for w in words}
            self.assertGreaterEqual(
                len(opcodes),
                min_forms,
                f"expected >= {min_forms} distinct forms for {enc_class}, got {len(opcodes)}",
            )
            if enc_class == "asisddiff":
                self.assertEqual(
                    {(w >> 12) & 0xF for w in words},
                    {9, 11, 13},
                    "asisddiff must exercise all 3 forms (SQDMLAL, SQDMLSL, SQDMULL)",
                )
            if enc_class == "asimdimm":
                imm8s = {(((w >> 16) & 0x7) << 5) | ((w >> 5) & 0x1F) for w in words}
                self.assertGreaterEqual(len(imm8s), 20, "asimdimm must randomize 8-bit immediate abc:defgh")
            if enc_class in ("asimdshf", "asisdshf"):
                immbs = {(w >> 16) & 0x7 for w in words}
                self.assertGreaterEqual(len(immbs), 6, f"{enc_class} must randomize shift immb")
            if enc_class in ("asimdelem", "asisdelem"):
                lanes = {(((w >> 11) & 1) << 2) | (((w >> 21) & 1) << 1) | ((w >> 20) & 1) for w in words}
                self.assertGreaterEqual(len(lanes), 6, f"{enc_class} must randomize lane index H:L:M")

        # Also confirm `asisdone` (`DUP` scalar element) varies `imm5` across valid sizes/lanes.
        asisdone_imm5s = {
            (_rand_fpsimd_dp_word(rng, "asisdone", has_fp16=has_fp16) >> 16) & 0x1F
            for _ in range(150)
        }
        self.assertGreaterEqual(
            len(asisdone_imm5s),
            4,
            f"expected >= 4 distinct imm5 values for asisdone, got {len(asisdone_imm5s)}",
        )
        self.assertTrue(all((imm5 & 0xF) != 0 for imm5 in asisdone_imm5s))

        # Verify `has_fp16=False` still provides full diversity across non-FP16 classes too.
        for enc_class, min_forms in min_forms_by_class.items():
            if enc_class in FP16_ONLY_CLASSES:
                continue
            opcodes_no16 = {
                _template_opcode_key(enc_class, _rand_fpsimd_dp_word(rng, enc_class, has_fp16=False))
                for _ in range(150)
            }
            self.assertGreaterEqual(
                len(opcodes_no16),
                min_forms,
                f"expected >= {min_forms} distinct forms for {enc_class} (has_fp16=False), got {len(opcodes_no16)}",
            )

        # Every cache_maint fuzz case must execute a real EL0 cache-maintenance instruction
        # (DC CVAU = 0xd50b7b20|Rt, IC IVAU = 0xd50b7520|Rt, DC ZVA = 0xd50b7420|Rt).
        cache_maint_opcodes = {0xD50B7B20, 0xD50B7520, 0xD50B7420}
        seen_cm = set()
        for i in range(60):
            tc = _rand_mem_case_for_class(rng, "cache_maint", i)
            matched = [w & 0xFFFF_FFE0 for w in tc.words if (w & 0xFFFF_FFE0) in cache_maint_opcodes]
            self.assertTrue(
                matched,
                f"cache_maint fuzz case #{i} lacked a real EL0 cache-maintenance instruction: "
                f"{[hex(w) for w in tc.words]}",
            )
            seen_cm.update(matched)
        self.assertEqual(seen_cm, cache_maint_opcodes)

    def test_extra_advsimd_same_and_misc_templates_cover_all_six_classes_and_fp16_gating(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from corpus_fpsimd import (
            FP16_ONLY_CLASSES,
            _build_extra_advsimd_dp_templates,
            _template_opcode_key,
        )

        extra_no16 = _build_extra_advsimd_dp_templates(has_fp16=False)
        extra_fp16 = _build_extra_advsimd_dp_templates(has_fp16=True)

        self.assertTrue(FP16_ONLY_CLASSES.isdisjoint(extra_no16.keys()))

        def assert_class_templates(
            enc_class: str,
            expected_count: int,
            samples: tuple[tuple[str, int], ...],
            fp16_only: bool = False,
        ) -> None:
            if fp16_only:
                self.assertNotIn(enc_class, extra_no16)
                self.assertIn(enc_class, extra_fp16)
                templates = extra_fp16[enc_class]
            else:
                self.assertIn(enc_class, extra_no16)
                self.assertEqual(extra_fp16[enc_class], extra_no16[enc_class])
                templates = extra_no16[enc_class]
            self.assertEqual(len(templates), expected_count)
            keys = {_template_opcode_key(enc_class, w) for w in templates}
            self.assertEqual(len(keys), expected_count)
            for name, word in samples:
                self.assertIn(
                    _template_opcode_key(enc_class, word),
                    keys,
                    f"missing {name} (0x{word:08x}) from {enc_class} extra templates",
                )

        assert_class_templates(
            "asimdsame",
            371,
            (
                ("ADD.4S", 0x4EA28420),
                ("MUL.4S", 0x4EA29C20),
                ("FADD.4S", 0x4E22D420),
                ("FMLA.4S", 0x4E22CC20),
                ("CMEQ.4S", 0x6EA28C20),
                ("AND.16B", 0x4E221C20),
                ("ADDP.2D", 0x4EE2BC20),
                ("PMUL.16B", 0x6E229C20),
            ),
        )
        assert_class_templates(
            "asimdsamefp16",
            48,
            (
                ("FADD.8H", 0x4E421420),
                ("FMLA.4H", 0x0E420C20),
                ("FDIV.8H", 0x6E423C20),
                ("FMINP.4H", 0x2EC23420),
            ),
            fp16_only=True,
        )
        assert_class_templates(
            "asimdmisc",
            262,
            (
                ("CNT.16B", 0x4E205820),
                ("ABS.4S", 0x4EA0B820),
                ("CLZ.4S", 0x6EA04820),
                ("FCVTNS.4S", 0x4E21A820),
                ("FCVTZU.2D", 0x6EE1B820),
                ("FCVTN.4H", 0x0E216820),
                ("FCVTL.4S", 0x0E217820),
                ("FSQRT.4S", 0x6EA1F820),
                ("URECPE.4S", 0x4EA1C820),
                ("RBIT.16B", 0x6E605820),
                ("SHLL.4S", 0x2E613820),
            ),
        )
        assert_class_templates(
            "asisdsame",
            66,
            (
                ("ADD D", 0x5EE28420),
                ("SUB D", 0x7EE28420),
                ("CMEQ D", 0x7EE28C20),
                ("SQADD B", 0x5E220C20),
                ("SQDMULH S", 0x5EA2B420),
                ("FMULX D", 0x5E62DC20),
                ("FABD S", 0x7EA2D420),
            ),
        )
        assert_class_templates(
            "asisdsamefp16",
            9,
            (
                ("FMULX H", 0x5E421C20),
                ("FACGT H", 0x7EC22C20),
                ("FRSQRTS H", 0x5EC23C20),
            ),
            fp16_only=True,
        )
        assert_class_templates(
            "asisdmisc",
            73,
            (
                ("ABS D", 0x5EE0B820),
                ("NEG D", 0x7EE0B820),
                ("SUQADD H", 0x5E603820),
                ("SQABS S", 0x5EA07820),
                ("SQXTUN B", 0x7E212820),
                ("SQXTN S", 0x5EA14820),
                ("UQXTN H", 0x7E614820),
                ("FCVTXN S", 0x7E616820),
                ("FCVTNS D", 0x5E61A820),
                ("FCVTZU S", 0x7EA1B820),
                ("SCVTF D", 0x5E61D820),
                ("FRECPX S", 0x5EA1F820),
            ),
        )

    def test_extra_advsimd_same_and_misc_templates_decode_ok_and_pass_silicon_diff(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        import random
        from corpus import TestCase
        from corpus_fpsimd import (
            _build_extra_advsimd_dp_templates,
            _rand_fp_state,
            _randomize_xml_template,
            detect_host_features,
        )
        from run import (
            AARCH64_DIR,
            RUN_PROJ_DIR,
            antt_env,
            ensure_lib_symlink,
            ensure_native_exec,
            resolve_antt_binary,
            resolve_cache_dir,
            run_native_batch,
            run_sharded_fp_check,
            setup_run_project,
        )

        antt_bin, lib_dir = resolve_antt_binary()
        cache_dir = resolve_cache_dir()
        ensure_lib_symlink(AARCH64_DIR, lib_dir)
        ensure_native_exec()
        has_fp16 = detect_host_features()["fp16"]

        non_fp16_classes = ("asimdsame", "asimdmisc", "asisdsame", "asisdmisc")
        fp16_classes = ("asimdsamefp16", "asisdsamefp16")
        extra_no16 = _build_extra_advsimd_dp_templates(has_fp16=False)
        extra_fp16 = _build_extra_advsimd_dp_templates(has_fp16=True)

        non_fp16_words = [w for c in non_fp16_classes for w in extra_no16[c]]
        fp16_words = [w for c in fp16_classes for w in extra_fp16[c]]

        # 1. Verify EVERY template decodes as `DecodeResult.ok` under `AArch64.Decode.decode`
        #    with matching `DecodeConfig`, and FP16 templates decode as `undefined` when `fp16 = false`.
        src_dir = setup_run_project(
            lib_dir,
            shard_names=[],
            all_mod=None,
            extra_mods=["SameMiscDecode"],
        )
        decode_mod = """from AArch64.Base.Bits use ofNat32
from AArch64.Config.DecodeConfig use DecodeConfig, DecodeConfig-baseline
from AArch64.Decode use DecodeResult, decode, ok, undefined, unmodelled
from AArch64.Proofs.Unfold.FpSimd use fpsimd
from Prim.Native.Nat use ℕ
from std.Bool use Bool, false, true
from std.List use List, [], all, ◌∷◌
from std.Path use refl, ◌≡◌

unfoldable isOk : DecodeResult → Bool
isOk (ok _) = true
isOk undefined = false
isOk unmodelled = false

unfoldable isUndef : DecodeResult → Bool
isUndef undefined = true
isUndef (ok _) = false
isUndef unmodelled = false

unfoldable cfgNo16 : DecodeConfig
cfgNo16 = record DecodeConfig-baseline { fp16 = false }

unfoldable cfgFp16 : DecodeConfig
cfgFp16 = record DecodeConfig-baseline { fp16 = true }

nonFp16Words : List ℕ
nonFp16Words = [ """ + ", ".join(str(w) for w in non_fp16_words) + """ ]

fp16Words : List ℕ
fp16Words = [ """ + ", ".join(str(w) for w in fp16_words) + """ ]

allNonFp16DecodeOk : all nonFp16Words (λ w. isOk (decode cfgNo16 (ofNat32 w))) ≡ true
unfolding fpsimd isOk cfgNo16 nonFp16Words
allNonFp16DecodeOk = refl

allFp16DecodeOk : all fp16Words (λ w. isOk (decode cfgFp16 (ofNat32 w))) ≡ true
unfolding fpsimd isOk cfgFp16 fp16Words
allFp16DecodeOk = refl

allFp16GatedWhenDisabled : all fp16Words (λ w. isUndef (decode cfgNo16 (ofNat32 w))) ≡ true
unfolding fpsimd isUndef cfgNo16 fp16Words
allFp16GatedWhenDisabled = refl
"""
        (src_dir / "SameMiscDecode.antt").write_text(decode_mod, encoding="utf-8")
        jobs = max(1, os.cpu_count() or 4)
        dec_res = subprocess.run(
            [str(antt_bin), "check", "-j", str(jobs), "--no-advice", "Run/SameMiscDecode.antt"],
            cwd=RUN_PROJ_DIR,
            env=antt_env(cache_dir),
            text=True,
            capture_output=True,
        )
        self.assertEqual(
            dec_res.returncode,
            0,
            f"AArch64.Decode check failed:\n{dec_res.stdout}\n{dec_res.stderr}",
        )

        # 2. Differentially execute EVERY host-active template across all 6 classes against
        #    native AArch64 silicon with randomized register operands and FP/AdvSIMD pre-state.
        active_classes = non_fp16_classes + (fp16_classes if has_fp16 else ())
        active_extra = extra_fp16 if has_fp16 else extra_no16
        rng = random.Random(0x119_5A3E)
        cases: list[TestCase] = []
        for cls in active_classes:
            for idx, tmpl in enumerate(active_extra[cls]):
                word = _randomize_xml_template(rng, cls, tmpl)
                cases.append(
                    TestCase(
                        name=f"tmpl_{cls}_{idx:03d}",
                        enc_class=cls,
                        desc=f"{cls} template #{idx} 0x{word:08x}",
                        words=[word],
                        pre=_rand_fp_state(rng, has_fp16=has_fp16),
                        uses_fp=True,
                    )
                )
        expected, _ = run_native_batch(cases)
        rc, _, out = run_sharded_fp_check(
            antt_bin, lib_dir, cache_dir, cases, expected, has_fp16, min(jobs * 2, 16), jobs
        )
        self.assertEqual(rc, 0, f"Differential silicon check failed across {len(cases)} templates:\n{out}")

    def test_invalid_and_conflicting_cli_flags_rejected(self) -> None:
        bad_invocations = [
            ["--ci", "--quick"],
            ["--inject-failure", "--nightly"],
            ["--inject-failure", "--fuzz-vectors", "4"],
            ["--inject-failure", "--ci"],
            ["--inject-failure", "--quick"],
            ["--inject-failure", "--xml-vectors"],
            ["--shards", "-1"],
            ["--jobs", "-1"],
            ["--shards", "-1", "--shards", "3"],
            ["--jobs", "-1", "--jobs", "3"],
            ["--fuzz-vectors", "-5"],
            ["--fuzz-vectors", "0"],
            ["--ci", "--fuzz-vectors", "4"],
            ["--quick", "--nightly"],
            ["--xml-vectors", "--fuzz-vectors", "4"],
            ["--fuzz-snippets", "5"],
            ["--chunk-size", "50"],
            ["--fuzz-vectors", "4", "--fuzz-snippets", "-1"],
            ["--fuzz-vectors", "4", "--chunk-size", "-1"],
            ["--fuzz-vectors", "4", "--chunk-size", "0"],
        ]
        for flags in bad_invocations:
            with self.subTest(flags=flags):
                res = subprocess.run(
                    [sys.executable, str(HERE / "run.py"), *flags],
                    env={**os.environ, "ANTT_BIN": ""},
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(
                    res.returncode,
                    2,
                    f"expected exit 2 for {flags}, got {res.returncode}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}",
                )
                self.assertEqual(res.stdout, "")
                self.assertRegex(res.stderr, r"error: .*--")

    def test_run_chunked_batch_wraps_native_crash_with_case_triage_context(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from corpus import build_int_fuzz_corpus
        from run import run_chunked_batch

        cases = build_int_fuzz_corpus(count=10, seed=0x1111)
        call_count = 0

        def crashing_native(chunk):
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                raise RuntimeError("native_exec failed with exit code 132: native_exec: fatal signal 4 on case 1")
            return [c.pre for c in chunk], 0.001

        with self.assertRaises(RuntimeError) as ctx:
            run_chunked_batch(
                label="Fuzz Int",
                cases=cases,
                chunk_size=4,
                native_fn=crashing_native,
                check_fn=lambda ch, exp: (0, 0.001, ""),
                dump_fn=lambda ch, exp, out: [],
            )
        msg = str(ctx.exception)
        self.assertIn("Fuzz Int", msg)
        self.assertIn("chunk 2/3", msg)
        self.assertIn("global offset 4", msg)
        self.assertIn(cases[5].name, msg)
        self.assertIn(f"0x{cases[5].words[0]:08x}", msg)

    def test_chunked_fuzz_execution_aborts_and_dumps_nf_on_mismatch(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from corpus import build_int_fuzz_corpus
        from run import (
            dump_nf_failures,
            ensure_native_exec,
            resolve_antt_binary,
            resolve_cache_dir,
            run_chunked_batch,
            run_native_batch,
            run_sharded_check,
        )

        antt_bin, lib_dir = resolve_antt_binary()
        cache_dir = resolve_cache_dir()
        ensure_native_exec()
        cases = build_int_fuzz_corpus(count=12, seed=0xCAFE)
        chunks_seen: list[int] = []
        dumped_decls: list[str] = []

        def fake_native(chunk):
            chunk_idx = len(chunks_seen)
            chunks_seen.append(len(chunk))
            expected, dt = run_native_batch(chunk)
            if chunk_idx == 1:
                expected[2].x[0] ^= 1
            return expected, dt

        def check_fn(chunk, expected):
            return run_sharded_check(antt_bin, lib_dir, cache_dir, chunk, expected, 2, 2)

        def dump_fn(chunk, expected, out):
            dumped_decls.extend(dump_nf_failures(antt_bin, lib_dir, cache_dir, chunk, expected, out))

        ok, _, _, num_chunks = run_chunked_batch(
            label="fuzz-int-test",
            cases=cases,
            chunk_size=4,
            native_fn=fake_native,
            check_fn=check_fn,
            dump_fn=dump_fn,
        )
        self.assertFalse(ok)
        self.assertEqual(chunks_seen, [4, 4])
        self.assertEqual(num_chunks, 2)
        self.assertEqual(dumped_decls, ["f2"])


if __name__ == "__main__":
    unittest.main()
