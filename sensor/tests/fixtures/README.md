# Sample PCAP Fixtures

All PCAP fixtures in this directory are small (< 10 KB), synthetic, and contain **no real malware or sensitive network traffic**.

| File | Description |
| :--- | :--- |
| `normal_dns.pcap` | Benign UDP and TCP port 53 DNS queries & responses (`A`, `AAAA`, `MX`, `TXT`, `CNAME`, `NS`, `SRV`, `PTR`, `SOA`, `ANY`, EDNS0, IDNA punycode). |
| `anomalies_lab.pcap` | Safe lab-only synthetic anomaly traffic: tunneling-like long subdomains, DGA-like names, NXDOMAIN bursts, periodic beaconing, and an unsolicited response. |
| `malformed_dns.pcap` | Crafted malformed packets (compression pointer loop, truncated DNS header, oversized RR count) to verify parser hardening. |
