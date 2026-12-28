"""Offline Arm XML fixture shared by the live integration tests."""

import unittest
from functools import lru_cache

from fetch import resolve_cache_dir
from manifest import DEFAULT_MANIFEST
from xml_parser import SpecIndex, parse_spec

_parse_cached = lru_cache(maxsize=1)(parse_spec)


def require_live_spec() -> SpecIndex:
    xml_dir = resolve_cache_dir() / "extracted" / DEFAULT_MANIFEST.extracted_subdir
    if not (xml_dir / "encodingindex.xml").is_file():
        raise unittest.SkipTest(f"Cached {DEFAULT_MANIFEST.release} ISA_A64_xml not present at {xml_dir}")
    return _parse_cached(xml_dir)
