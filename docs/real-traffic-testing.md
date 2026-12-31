# Real-Traffic Validation, Consent & Privacy Guide

> **Authorization rule:** Only capture or replay DNS traffic from networks you own or have explicit
> written authorization to monitor.

## Strict Privacy Rules (Never Commit Real Captures)
- **Never commit** `.pcap`, `.pcapng`, raw DNS logs, client IP lists, or private internal domains
  to git.
- Commit **only**: scripts, aggregate counts, tuning summaries, and HMAC-pseudonymized fixtures
  (using a secret stored outside the repository via `PSEUDONYMIZE_SECRET`).
- Treat external malware DNS PCAPs strictly as **untrusted hostile input** — replay them only in
  an isolated sandbox or offline parser (never resolve malware domains live).

## Recommended Validation Workflow (`dnsdash validate`)
1. **Capture or replay N days** (ideally >= 7 days) into an isolated instance.
2. **Generate report & triage sheet:**
   ```bash
   dnsdash validate report --input alerts.json --out-dir ./validation_out --anonymize
   ```
   Produces:
   - `report.json`: alert volume per detector per day, top alerting domains/devices (HMAC-pseudonymized).
   - `triage.csv`: spreadsheet-safe CSV (`alert_id,day,detector,severity,domain,client,label`) where you mark each alert `tp` (true positive) or `fp` (false positive).
3. **Split by day & tune (never tune on reported days):**
   ```bash
   dnsdash validate tune \
     --triage ./validation_out/triage.csv \
     --train-days 2026-12-01,2026-12-02,2026-12-03 \
     --eval-days 2026-12-04,2026-12-05
   ```
   `dnsdash validate tune` refuses overlapping `train_days` and `eval_days` and prints:
   - Per-detector recommended severity threshold (chosen on `train_days` only)
   - Allowlist domain candidates (`>= 2` FP and `0` TP on `train_days` only)
   - **Before vs. after precision** measured strictly on held-out `eval_days`

## Public PCAP Evaluation Sources (External — Not Bundled)
| Corpus Type | Example Source | License / Terms | Handling |
|-------------|----------------|-----------------|----------|
| Benign DNS | Operator-owned office/home lab capture or university traces (e.g., MAWI/CAIDA where authorized) | Check dataset TOS before downloading | Never commit raw IPs/domains |
| Malware DNS | Stratosphere IPS CTU-13 / Malware-Traffic-Analysis.net | Research/educational terms; attribution required | Untrusted hostile data; offline parse only |

Run `python api/scripts/eval_public_pcaps.py --benign-dir <dir> --malware-dir <dir>` to produce
real-data metrics; without local PCAPs it reports **`not measured`**.
