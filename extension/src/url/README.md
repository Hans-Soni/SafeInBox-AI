# `extension/src/url/` — Deterministic URL Threat Parser

Provides fast, offline, zero-network URL lexical and structural security analysis shared across the extension and ML feature pipeline.

## Files & Their Use

| File | Use |
| --- | --- |
| `urlThreatParser.js` | Validates HTTP(S) URLs without making network requests; detects IDN homographs, brand lookalikes, high-entropy/DGA domains, private or alternate-encoded IPv4 hosts, open redirects, SQLi/path-traversal markers, and inline credentials; outputs 32 numerical features and 128 character IDs for `urlInferenceWorker.js`. |
