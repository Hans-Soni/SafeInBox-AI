# `extension/src/email/` — Email Text & Link Extraction

Client-side email analysis modules shared between `contentScript.js` and the Side Panel.

## Files in This Folder

| File | Purpose |
| --- | --- |
| `emailTextAnalyzer.js` | Deterministic email heuristic engine evaluating sender spoofing (DMARC/SPF/DKIM, display-name cloaking, lookalike domains, Reply-To divergence), manipulation radar cues (urgency, authority, financial, credentials), and fused ML risk. |
| `urlCandidateExtractor.js` | Extracts, normalizes, and deduplicates hyperlink targets, raw URLs, `www.` links, and bare domains from email bodies and pasted text. |
