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
    sp: int = 0xDEAD_BEEF_1234_5679,
    nzcv: int = 0,
    tpidr: int = 0x1122_3344_5566_7788,
    fpcr: int = 0,
    fpsr: int = 0,
    branch_delta: int = 0,
    patch_reg: int = -1,
    pc_align: int = 0,
) -> dict:
    xs = list(x) if x is not None else [(0x1000_0000_0000_0000 + i * 0x0101_0101) for i in range(31)]
    parts = [str(len(words))]
    parts.extend(f"{w:08x}" for w in words)
    parts.extend([str(branch_delta), str(patch_reg), str(pc_align)])
    parts.extend([f"{nzcv & 0xF:x}", f"{sp:x}", f"{tpidr:x}", f"{fpcr:x}", f"{fpsr:x}"])
    parts.extend(f"{v:x}" for v in xs)
    payload = " ".join(parts) + "\n"
    res = subprocess.run([str(NATIVE_BIN)], input=payload, text=True, capture_output=True, check=True)
    toks = res.stdout.strip().split()
    assert len(toks) == 38, f"expected 38 tokens, got {len(toks)}: {res.stdout!r}"
    return {
        "pc_in": int(toks[0], 16),
        "nzcv": int(toks[1], 16),
        "pc_out": int(toks[2], 16),
        "sp": int(toks[3], 16),
        "tpidr": int(toks[4], 16),
        "fpcr": int(toks[5], 16),
        "fpsr": int(toks[6], 16),
        "x": [int(toks[7 + i], 16) for i in range(31)],
    }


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


class TestDiffHarnessOrchestrator(unittest.TestCase):
    RUN_PY = HERE / "run.py"

    def test_quick_mode_passes_end_to_end(self) -> None:
        res = subprocess.run(
            [sys.executable, str(self.RUN_PY), "--quick"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
        self.assertIn("0 mismatches", res.stdout)
        self.assertIn("Steps/insn", res.stdout)
        self.assertIn("Baseline comparison:", res.stdout)

    def test_ci_mode_full_classes_1000_insn_and_inject_failure_gate(self) -> None:
        res = subprocess.run(
            [sys.executable, str(self.RUN_PY), "--ci"],
            text=True,
            capture_output=True,
        )
        self.assertEqual(res.returncode, 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}")
        self.assertIn("25 Encoding Classes", res.stdout)
        self.assertIn("1000", res.stdout)
        self.assertIn("CI self-check: PASS", res.stdout)
        self.assertIn("0 mismatches", res.stdout)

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


if __name__ == "__main__":
    unittest.main()
