# Detection Engine v2 — Advanced Detectors & Evaluation Honesty (`docs/detection-v2.md`)

## Evaluation Honesty Statement (**Synthetic** vs. Real-Traffic)

- **All committed detector metrics in this document are `synthetic`** (generated/styled fixtures, not real enterprise or live-malware PCAP captures). Real-traffic validation is performed via `dnsdash validate` and `api/scripts/eval_public_pcaps.py` (see `docs/real-traffic-testing.md`); until an operator supplies labeled real traffic, real-world precision/recall remain **not measured**.

- **`heldout_eval.json` Provenance:** The committed `api/tests/fixtures/heldout_eval.json` was **synthetically styled after Tranco top-domain patterns** (it was *not* downloaded from a live Tranco endpoint during CI). To evaluate against a real dated Tranco list, run `python api/scripts/fetch_tranco_heldout.py --count 500`.
- **What "1.000 Precision / Recall" Does NOT Mean:** High scores on synthetic random-string DGA families (`conficker_like`, `locky_like`, `cryptolocker_like`, `bamital_like`, `alnum_random`) and synthetic suspicious domains **do not** guarantee equivalent real-world accuracy. Real-world networks face:
  - Dictionary-based DGAs (e.g., Matsnu, Suppobox) that resemble benign words.
  - Legitimate weird DNS traffic: CDN UUID subdomains, DKIM/DMARC `TXT` records, AV/EDR cloud lookup hashes, reverse DNS (`in-addr.arpa`), and OS connectivity checks.

## Phase 5 Detectors & Benign-Heavy Considerations

| Detector | Key Signals | Benign-Heavy Exemptions / Tuning |
| :--- | :--- | :--- |
| `dns_tunneling` | Per-`(client, eTLD+1)` unique-subdomain ratio, bytes/min, mean entropy, TXT/NULL/CNAME share, interval CV | Exempts `_dmarc`, `_domainkey`, `.arpa`, `.local`, `.internal` |
| `ml_dga` | 9 lexical features, SHA-256-verified JSON logistic regression, SHAP-lite `top_contributors` | Disables gracefully (`model_missing` / `hash_mismatch`) if artifact absent/tampered |
| `fast_flux` | Distinct `A`/`AAAA` IPs per eTLD+1 in window + low `ttl_min <= 300` | Large CDNs rotate IPs quickly; allowlist trusted CDN domains |
| `dns_spoofing` | `unsolicited_response` status or conflicting answer IPs for same `(client, domain, TXID)` | Anycast/retry race conditions may occasionally trigger |
| `dns_rebinding` | Public domain resolving to RFC1918/loopback/link-local/unspecified IP | Exempts `localhost`, `.local`, `.internal`, `.lan`, `.arpa`, `.corp` |
| `typosquat_homograph` | Damerau-Levenshtein, keyboard-adjacency, TLD swap, combosquatting, mixed-script, punycode/UTS #39 skeleton | Exact match to protected brand domain is ignored |
