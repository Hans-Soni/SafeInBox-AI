# `extension/src/url/` — Deterministic URL Threat Parser

## Files in This Folder

| File | Purpose |
| --- | --- |
| `urlThreatParser.js` | Parses and validates HTTP(S) URLs without making network requests; extracts 32-dim model features and 128-token char IDs; detects IDN homographs, typosquatting, high-entropy domains, private/alternate IPs, open redirects, SQLi/encoded injections, and inline credentials. |
