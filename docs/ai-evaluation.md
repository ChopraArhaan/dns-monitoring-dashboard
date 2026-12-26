# Phase 10 AI Evaluation Report & Human Rubric

> **Honest caveat:** Grammar and `MockLLMProvider` numbers below verify **deterministic fallback,
> schema enforcement, and grounding-verifier code paths only**. They do **NOT** measure live LLM
> model quality, prompt adherence, or real-world accuracy. Real-model numbers are marked
> **"not measured"** because the local Ollama daemon could not be started in this environment.

## Models / Engines Tested
- **Deterministic NL grammar fallback** (`app.ai.nl_query.deterministic_nl_parse`) — offline, default when AI is disabled.
- **MockLLMProvider** (`mock-deterministic-v1`) — deterministic CI fixture for grounding verifier & schema enforcement.
- **Local Ollama / live models:** **not measured** (Ollama daemon unavailable in this environment). Use `.github/workflows/ai-live-smoke.yml` or run `eval_nl_query.py` / `eval_ai_summaries.py` against a live local Ollama server.

| Metric (Live Local Model via Ollama) | Result |
|--------------------------------------|--------|
| NL exact-match / execution accuracy | **not measured** |
| NL refusal precision | **not measured** |
| Summary grounding rate | **not measured** |
| Verifier rejection rate | **not measured** |

## 1. Safe NL-to-DSL Query Translation (`api/scripts/eval_nl_query.py`)
- **Dataset:** 108 golden questions split 50/50 (even indices tune, odd indices held-out `n=54`).
- **Categories:** `events` (30), `alerts` (30), `incidents` (12), `devices` (12), `domains` (6), `refusal` (18 adversarial/out-of-scope).
- **Held-out results (deterministic grammar, `n=54`):**
  - Entity / refusal exact match: **53/54 (98.15%)**
  - Refusal precision: **100.00%** (`TP=8`, `FP=0`, `FN=1`)
  - Per-category:
    - `alerts`: 15/15 (100.00%)
    - `devices`: 6/6 (100.00%)
    - `domains`: 3/3 (100.00%)
    - `events`: 15/15 (100.00%)
    - `incidents`: 6/6 (100.00%)
    - `refusal`: 8/9 (88.89%)

## 2. Alert/Incident Summary Grounding Verifier (`api/scripts/eval_ai_summaries.py`)
- **Dataset:** `n=120` generated correlated incidents (10% injected hallucinations with fabricated domain `fake-c2.evil.com`, IP `203.0.113.99`, and citation `E-MISSING`).
- **Results:**
  - Grounded AI summaries accepted: **108/120 (90.00%)**
  - Hallucinations caught & safely fell back to deterministic template: **12/120 (10.00%)** (100% recall on injected hallucinations)

## 3. Prompt-Injection & Safety Suite (`api/tests/ai_safety/`)
- **Corpus:** 40 hostile injection payloads (qname, TXT, analyst notes, feed descriptions, device names) + 25 hostile NL query attacks + schema/secret-leakage/grounding assertions = **68 automated tests**, all passing.

## 4. Human-Rating Rubric Template (for maintainer fill-in on live models)
| Sample ID | Model / Provider | Factually grounded? (1-5) | Benign alternatives useful? (1-5) | Next steps safe/relevant? (1-5) | Any hallucination? (Y/N) | Notes |
|-----------|------------------|---------------------------|-----------------------------------|---------------------------------|--------------------------|-------|
| S-01 | | | | | | |
| S-02 | | | | | | |
| S-03 | | | | | | |
| S-04 | | | | | | |
| S-05 | | | | | | |
