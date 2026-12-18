# 🔗 `extension/src/url/` — Deterministic URL Parser & Threat Heuristics

Fast, zero-network URL canonicalization and lexical risk engine.

## 📄 Files
| File | Purpose |
| :--- | :--- |
| `urlThreatParser.js` | Normalizes URLs, blocks dangerous schemes (`javascript:`, `data:`), detects mixed-script IDN/punycode homographs, measures domain entropy, flags SQLi/encoded injections, detects private/nonstandard IP encodings, and produces fixed-length model feature vectors. |
