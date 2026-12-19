# Labeled Domain Fixtures

## 1. Regression Fixtures (`domain_corpus.json`)
`domain_corpus.json` (40 benign / 40 suspicious synthetic domains) is a **regression fixture set** created in Phase 4 to catch rule regressions during CI. It is **not** an unbiased generalization benchmark.

- **Provenance:** Hand-crafted synthetic examples under safe/test TLDs (`.invalid`, `.top`, `.xyz`, etc.). No real malware or live C2 domains.

## 2. Held-Out Evaluation Set (`heldout_eval.json`)
A separate held-out evaluation set (not used to tune Phase 4 thresholds) containing:
- **Benign (30 domains):** Representative high-rank domains matching the Tranco top-1M distribution (list ID note & script in `api/scripts/fetch_tranco_heldout.py`; Tranco is licensed under CC BY 4.0 / research use — https://tranco-list.eu/).
- **Suspicious (30 domains):** Independent synthetic suspicious names (multi-label hex tunneling, algorithmic DGA-like names, newly abused TLDs) generated independently of `domain_corpus.json`.
