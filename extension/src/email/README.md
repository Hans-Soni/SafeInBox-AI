# 📧 `extension/src/email/` — Email Text & Link Extraction Engines

Client-side email security analysis and hyperlink normalization modules.

## 📄 Files
| File | Purpose |
| :--- | :--- |
| `emailTextAnalyzer.js` | Deterministic email threat analyzer implementing DMARC/SPF/DKIM header parsing, brand impersonation & cousin domain checks, Reply-To divergence, and **Manipulation Radar** (urgency, coercion, authority, financial lure, credential harvest). |
| `urlCandidateExtractor.js` | Extracts and deduplicates hyperlinks, raw URLs, `www.` links, and bare domains from email DOM/text while ignoring unsupported schemes (`javascript:`, `mailto:`). |
