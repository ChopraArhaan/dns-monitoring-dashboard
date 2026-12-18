# Labeled Domain Test Corpus

## Provenance & Safety
`domain_corpus.json` is a synthetic, lab-safe evaluation corpus created for Phase 4 (`#17`). It contains **no real malware or live C2 infrastructure**:
- **Benign (`label: "benign"`, 40 domains):** Common public websites, CDNs, cloud services, and standard developer infrastructure.
- **Suspicious (`label: "suspicious"`, 40 domains):** Synthetically generated examples representing high-abuse TLDs (`.top`, `.xyz`, `.tk`, `.click`, `.zip`), long/deep tunneling-like subdomains, and high-entropy / anomalous-n-gram DGA-like labels under `.invalid` / test TLDs.
