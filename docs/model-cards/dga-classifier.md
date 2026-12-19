# Model Card — DGA Lexical Classifier (`ml_dga`)

## Model Details
- **Version:** `1.0.0`
- **Architecture:** Standardized Logistic Regression trained in pure Python (`api/scripts/train_dga.py`), exported as SHA-256-verified JSON (`api/models/dga_model.json` + `dga_manifest.json`).
- **Safety:** Zero `pickle`/`joblib` deserialization. The detector verifies SHA-256 against `dga_manifest.json` on load and disables itself gracefully (`status: "model_missing"` / `"hash_mismatch"`) if the artifact is missing or tampered.
- **Seed:** `42`
- **License:** Synthetic / MIT

## Features (9 Lexical Features)
`length`, `entropy`, `ngram_score`, `vowel_ratio`, `digit_ratio`, `consonant_run_max`, `unique_char_ratio`, `hyphen_ratio`, `hex_char_ratio` (extracted from eTLD+1 SLD via bundled Public Suffix List).

## Explainability
Every alert records the predicted `dga_probability`, `threshold`, all 9 raw feature values, and the top 4 linear feature contributions (`coef_i * z_i`, SHAP-lite).

## Evaluation (Leave-One-Family-Out, No Data Leakage)
Trained and evaluated by holding out an entire synthetic DGA family per fold (`conficker_like`, `locky_like`, `cryptolocker_like`, `bamital_like`, `alnum_random`) against a held-out benign split (`threshold = 0.65`).

| Fold (Held-Out Family) | Precision | Recall | F1 | PR-AUC | FPR |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `conficker_like` | 1.0000 | 0.9167 | 0.9565 | 1.0000 | 0.0000 |
| `locky_like` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `cryptolocker_like` | 1.0000 | 0.9667 | 0.9831 | 1.0000 | 0.0000 |
| `bamital_like` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `alnum_random` | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| **Average LOFO** | **1.0000** | **0.9767** | **0.9879** | **1.0000** | **0.0000** |

## Limitations
- **Synthetic training corpus:** Real-world dictionary-based DGAs (e.g. Matsnu, Suppobox) and legitimate UUID/CDN hostnames are harder than random-character synthetic families.
- **Not a standalone verdict:** Always combine with behavioral signals, NXDOMAIN bursts, and threat-intel enrichment (Phases 6–7).
