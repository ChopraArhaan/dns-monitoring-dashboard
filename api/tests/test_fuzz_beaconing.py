"""Hypothesis property tests for beaconing interval-analysis math."""

import math

from hypothesis import given, settings
from hypothesis import strategies as st

from app.behavioral.beaconing import (
    bowley_skewness,
    coefficient_of_variation,
    median_abs_deviation,
)


@given(
    st.lists(
        st.floats(min_value=0.0, max_value=1e5, allow_nan=False, allow_infinity=False),
        min_size=0,
        max_size=50,
    )
)
@settings(max_examples=120)
def test_interval_math_finite_and_bounded(values: list[float]) -> None:
    """CV, MAD, and Bowley skewness always return finite, well-bounded numbers."""
    cv = coefficient_of_variation(values)
    mad = median_abs_deviation(values)
    skew = bowley_skewness(values)
    assert math.isfinite(cv) and cv >= 0.0
    assert math.isfinite(mad) and mad >= 0.0
    assert math.isfinite(skew) and -1.0001 <= skew <= 1.0001
