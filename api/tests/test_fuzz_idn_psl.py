"""Hypothesis property/fuzz tests for IDN decoding and PSL eTLD+1 handling."""

from hypothesis import given, settings
from hypothesis import strategies as st

from app.detection.psl import registered_domain
from app.detection.typosquat import damerau_levenshtein, decode_idn, has_mixed_scripts, to_skeleton


@given(st.text(min_size=0, max_size=260))
@settings(max_examples=150)
def test_fuzz_psl_and_idn_never_crash(raw: str) -> None:
    """PSL registered_domain, decode_idn, skeleton, and mixed-script checks never crash."""
    reg = registered_domain(raw)
    dec = decode_idn(raw)
    skel = to_skeleton(dec)
    assert isinstance(reg, str)
    assert isinstance(dec, str)
    assert isinstance(skel, str)
    assert isinstance(has_mixed_scripts(dec), bool)


@given(st.text(min_size=0, max_size=40), st.text(min_size=0, max_size=40))
@settings(max_examples=100)
def test_damerau_levenshtein_properties(a: str, b: str) -> None:
    """Distance is symmetric, non-negative, and zero iff strings match."""
    d_ab = damerau_levenshtein(a, b)
    d_ba = damerau_levenshtein(b, a)
    assert d_ab >= 0
    assert d_ab == d_ba
    assert (d_ab == 0) == (a == b)
