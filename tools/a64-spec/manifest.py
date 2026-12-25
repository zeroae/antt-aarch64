"""Pinned manifest and ARMv8.2-A baseline feature policy for Arm ISA_A64_xml (2026-06).

Per ADR-0001-005 and ADR-0001-012, this repository never commits or redistributes
Arm ISA_A64_xml files. Only the official Arm CDN URL and verified SHA-256 digest
are recorded here; XML archives are downloaded and unpacked on demand into a
gitignored cache directory.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOL_DIR.parent.parent
DEFAULT_CACHE_DIR = REPO_ROOT / ".antt-cache" / "a64-spec"

SPEC_RELEASE = "2026-06"
ARCHIVE_FILENAME = "ISA_A64_xml_A_profile-2026-06.tar.gz"
ARCHIVE_URL = (
    "https://developer.arm.com/-/cdn-downloads/permalink/"
    "Exploration-Tools-A64-ISA/ISA_A64/"
    "ISA_A64_xml_A_profile-2026-06.tar.gz"
)
ARCHIVE_SHA256 = "63a01a1696483bbe2edfef9e0f0cd053d6c1c619ec0587876cb7a60bb344f354"
EXTRACTED_SUBDIR = "ISA_A64_xml_A_profile-2026-06"


@dataclass(frozen=True)
class SpecManifest:
    release: str
    filename: str
    url: str
    sha256: str
    extracted_subdir: str


DEFAULT_MANIFEST = SpecManifest(
    release=SPEC_RELEASE,
    filename=ARCHIVE_FILENAME,
    url=ARCHIVE_URL,
    sha256=ARCHIVE_SHA256,
    extracted_subdir=EXTRACTED_SUBDIR,
)

# Non-SVE/SME top-level A64 encoding groups in encodingindex.xml.
BASELINE_TOP_GROUPS: tuple[str, ...] = (
    "reserved",
    "dpimm",
    "control",
    "dpreg",
    "ldst",
    "simd_dp",
)

# Architectural features in our ARMv8.2-A + LSE + FP/FP16 + AdvSIMD + CRC32 + RDM baseline
# (ADR-0001-003). Empty string represents base ARMv8.0-A instructions without an arch_variant.
BASELINE_FEATURE_ATOMS: frozenset[str] = frozenset(
    {
        "",
        "FEAT_LSE",
        "FEAT_FP",
        "FEAT_FP16",
        "FEAT_AdvSIMD",
        "FEAT_CRC32",
        "FEAT_RDM",
    }
)

# Optional ARMv8.2-A cryptographic extensions explicitly excluded from our baseline
# per Spec #19 / ADR-0001-003: `FEAT_AES`, 64-bit `FEAT_PMULL`, and
# `FEAT_SHA1`/`FEAT_SHA256`/`FEAT_SHA512`/`FEAT_SHA3` remain `DecodeResult.unmodelled`,
# while `FEAT_SM3`/`FEAT_SM4` decode as `DecodeResult.undefined`.
EXCLUDED_CRYPTO_FEATURES: frozenset[str] = frozenset(
    {
        "FEAT_AES",
        "FEAT_PMULL",
        "FEAT_SHA1",
        "FEAT_SHA256",
        "FEAT_SHA512",
        "FEAT_SHA3",
        "FEAT_SM3",
        "FEAT_SM4",
    }
)

# Mapping from Arm XML feature identifiers to AArch64.Config.Feature constructor names.
FEATURE_TO_ANTT: dict[str, str] = {
    "FEAT_LSE": "lse",
    "FEAT_FP": "fp",
    "FEAT_AdvSIMD": "advsimd",
    "FEAT_CRC32": "crc32",
    "FEAT_RDM": "rdm",
    "FEAT_FP16": "fp16",
}

# The 45 Encoding Classes implemented in AArch64.Decode prior to FP/AdvSIMD (#19):
# 1 reserved + 6 dpimm + 11 control + 10 dpreg + 17 scalar/LSE/excl/ord ldst.
IMPLEMENTED_45_CLASSES: frozenset[str] = frozenset(
    {
        # reserved (1)
        "perm_undef",
        # dpimm (6)
        "addsub_imm",
        "bitfield",
        "extract",
        "log_imm",
        "movewide",
        "pcreladdr",
        # control (11)
        "barriers",
        "branch_imm",
        "branch_reg",
        "compbranch",
        "condbranch",
        "exception",
        "hints",
        "pstate",
        "systeminstrs",
        "systemmove",
        "testbranch",
        # dpreg (10)
        "addsub_carry",
        "addsub_ext",
        "addsub_shift",
        "condcmp_imm",
        "condcmp_reg",
        "condsel",
        "dp_1src",
        "dp_2src",
        "dp_3src",
        "log_shift",
        # ldst scalar/pair/exclusive/ordered/LSE (17)
        "comswap",
        "comswappr",
        "ldst_immpost",
        "ldst_immpre",
        "ldst_pos",
        "ldst_regoff",
        "ldst_unpriv",
        "ldst_unscaled",
        "ldstexclp",
        "ldstexclr",
        "ldstnapair_offs",
        "ldstord",
        "ldstpair_off",
        "ldstpair_post",
        "ldstpair_pre",
        "loadlit",
        "memop",
    }
)

# FP/AdvSIMD Encoding Classes targeted by gen_tables.py:
# 9 scalar FP + 14 vector AdvSIMD + 10 scalar AdvSIMD + 4 AdvSIMD structure load/store.
SCALAR_FP_CLASSES: tuple[str, ...] = (
    "float2fix",
    "float2int",
    "floatccmp",
    "floatcmp",
    "floatdp1",
    "floatdp2",
    "floatdp3",
    "floatimm",
    "floatsel",
)

ADVSIMD_VEC_CORE_CLASSES: tuple[str, ...] = (
    "asimdall",
    "asimdmisc",
    "asimdmiscfp16",
    "asimdsame",
    "asimdsame2",
    "asimdsamefp16",
)

ADVSIMD_VEC_LANE_CLASSES: tuple[str, ...] = (
    "asimddiff",
    "asimdelem",
    "asimdext",
    "asimdimm",
    "asimdins",
    "asimdperm",
    "asimdshf",
    "asimdtbl",
)

ADVSIMD_SCALAR_CLASSES: tuple[str, ...] = (
    "asisddiff",
    "asisdelem",
    "asisdmisc",
    "asisdmiscfp16",
    "asisdone",
    "asisdpair",
    "asisdsame",
    "asisdsame2",
    "asisdsamefp16",
    "asisdshf",
)

ADVSIMD_STRUCT_LDST_CLASSES: tuple[str, ...] = (
    "asisdlse",
    "asisdlsep",
    "asisdlso",
    "asisdlsop",
)

# Currently implemented Encoding Classes in AArch64.Decode (100% of all 82 ARMv8.2-A baseline classes):
# 45 core/scalar/LSE + 9 scalar FP + 4 AdvSIMD structure ldst + 6 vector core + 8 vector lane
# + 10 scalar AdvSIMD = 82.
IMPLEMENTED_CLASSES: frozenset[str] = (
    IMPLEMENTED_45_CLASSES
    | frozenset(SCALAR_FP_CLASSES)
    | frozenset(ADVSIMD_STRUCT_LDST_CLASSES)
    | frozenset(ADVSIMD_VEC_CORE_CLASSES)
    | frozenset(ADVSIMD_VEC_LANE_CLASSES)
    | frozenset(ADVSIMD_SCALAR_CLASSES)
)

FP_SIMD_TABLE_CLASSES: tuple[str, ...] = (
    *SCALAR_FP_CLASSES,
    *ADVSIMD_VEC_CORE_CLASSES,
    *ADVSIMD_VEC_LANE_CLASSES,
    *ADVSIMD_SCALAR_CLASSES,
    *ADVSIMD_STRUCT_LDST_CLASSES,
)
