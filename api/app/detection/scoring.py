"""Reusable domain lexical scoring: Shannon entropy and character n-gram anomaly score."""

from __future__ import annotations

import math
from collections import Counter

# Common English/domain bigrams (normalized frequency proxy)
COMMON_BIGRAMS = frozenset(
    {
        "th",
        "he",
        "in",
        "er",
        "an",
        "re",
        "on",
        "at",
        "en",
        "nd",
        "ti",
        "es",
        "or",
        "te",
        "of",
        "ed",
        "is",
        "it",
        "al",
        "ar",
        "st",
        "to",
        "nt",
        "ng",
        "se",
        "ha",
        "as",
        "ou",
        "io",
        "le",
        "ve",
        "co",
        "me",
        "de",
        "hi",
        "ri",
        "ro",
        "ic",
        "ne",
        "ea",
        "ra",
        "ce",
        "li",
        "ch",
        "ll",
        "be",
        "ma",
        "si",
        "om",
        "ur",
        "ca",
        "el",
        "ta",
        "la",
        "ns",
        "di",
        "fo",
        "ho",
        "pe",
        "ec",
        "pr",
        "no",
        "ct",
        "us",
        "ac",
        "ot",
        "il",
        "tr",
        "ly",
        "nc",
        "et",
        "ut",
        "ss",
        "so",
        "rs",
        "un",
        "lo",
        "wa",
        "ge",
        "ie",
        "ee",
        "wi",
        "ad",
        "ap",
        "oo",
        "da",
        "po",
        "pa",
        "mo",
        "mi",
        "go",
        "op",
        "cl",
        "db",
        "cdn",
        "pi",
    }
)
VOWELS = frozenset("aeiou")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def char_ngram_score(label: str) -> float:
    """Score a domain label's character n-gram randomness in [0.0, 1.0].

    Higher values indicate less natural/English-like character transitions
    (e.g. hex/base32 tunneling payloads or DGA strings).
    """
    clean = label.strip().lower()
    if len(clean) < 4:
        return 0.0

    alnum = [c for c in clean if c.isalnum()]
    if len(alnum) < 4:
        return 0.0

    bigrams = [f"{alnum[i]}{alnum[i + 1]}" for i in range(len(alnum) - 1)]
    uncommon_ratio = sum(1 for bg in bigrams if bg not in COMMON_BIGRAMS) / len(bigrams)

    digit_ratio = sum(1 for c in alnum if c.isdigit()) / len(alnum)
    vowel_ratio = sum(1 for c in alnum if c in VOWELS) / len(alnum)
    vowel_penalty = 0.0 if 0.18 <= vowel_ratio <= 0.65 else 0.25

    score = (0.65 * uncommon_ratio) + (0.25 * digit_ratio) + vowel_penalty
    return round(max(0.0, min(1.0, score)), 4)


def extract_domain_labels(domain: str) -> list[str]:
    """Return non-empty lowercase labels for a domain name."""
    return [lbl for lbl in domain.strip(".").lower().split(".") if lbl]
