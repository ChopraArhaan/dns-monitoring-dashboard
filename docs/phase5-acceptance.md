# Phase 5 Acceptance Audit (`docs/phase5-acceptance.md`)

Audit of Phase 5 (`#19`–`#22`, merged via PR `#59`) conducted at the start of Phase 6, tracking closure commits.

| Acceptance Item | Initial Status | Final Status | Evidence |
| :--- | :---: | :---: | :--- |
| `#19` DNS tunneling detector (per client+eTLD+1, entropy, bytes/min, TXT/NULL/CNAME, periodicity) | done | done | `api/app/detection/advanced_detectors.py` (`DnsTunnelingDetector`), `api/tests/test_phase5_advanced.py::test_dns_tunneling_and_benign_exceptions` |
| `#19` Bundled PSL + update script | done | done | `api/app/detection/psl.py`, `api/app/detection/data/public_suffix_list.dat`, `api/scripts/update_psl.py` |
| `#19` IDN & PSL Hypothesis fuzz/property tests | missing | done (Phase 6 Step 0) | `api/tests/test_fuzz_idn_psl.py` |
| `#19` Benign-heavy FP notes & `docs/detection-v2.md` | partial | done (Phase 6 Step 0) | `docs/detection-v2.md` |
| `#20` ML DGA lexical classifier, safe artifact (no pickle), SHA-256 verification, missing-model fallback | done | done | `api/app/detection/dga.py`, `api/models/dga_model.json`, `api/models/dga_manifest.json` |
| `#20` Family-split LOFO training script + model card | done | done | `api/scripts/train_dga.py`, `docs/model-cards/dga-classifier.md` |
| `#20` Evaluation honesty on `heldout_eval.json` & dictionary DGA limits | partial | done (Phase 6 Step 0) | `docs/detection-v2.md` explicitly states synthetic styling vs. live Tranco download and removes claims of real-world perfection |
| `#21` Fast-flux, DNS spoofing, DNS rebinding detectors | done | done | `api/app/detection/advanced_detectors.py`, `api/tests/test_phase5_advanced.py::test_fast_flux_spoofing_and_rebinding` |
| `#21` Simulator scenarios for `fast_flux`, `rebinding`, `typosquat` | missing | done (Phase 6 Step 0) | `sensor/dns_sensor/simulator.py` |
| `#22` Typosquatting & IDN homograph detector + `/api/v1/brands` CRUD | done | done | `api/app/detection/typosquat.py`, `api/app/routers/detectors.py`, `api/alembic/versions/0006_protected_brands.py` |
| `#22` Damerau-Levenshtein, keyboard-adjacency, TLD swap, combosquatting, mixed-script, UTS #39 fetch script | partial | done (Phase 6 Step 0) | `api/app/detection/typosquat.py`, `api/scripts/update_confusables.py` |
| UI: Detector settings page, Protected Brands management, ML feature contribution chart | missing | done (Phase 6 Step 0) | `frontend/src/components/DetectorsPanel.tsx`, `frontend/src/components/AlertsPanel.tsx` |
