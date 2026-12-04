# `extension/src/` — Extension Source Code

Contains all modular JavaScript and CSS source files powering the SafeInbox AI extension.

## Subfolders

| Subfolder | Purpose |
| --- | --- |
| `background/` | Manifest V3 service worker (`serviceWorker.js`) handling caching, message routing, context menus, alarms, and optional cloud sync. |
| `content/` | Page-level content scripts and styles for webmail in-page security banners and general web-link inspection. |
| `email/` | Email text heuristic analyzer and URL/domain candidate extractor. |
| `ml/` | Local ONNX Runtime Web worker host and Web Worker scripts for URL and email text inference. |
| `ui/` | Controllers and stylesheets for `sidepanel.html`, `welcome.html`, and `terms.html`. |
| `url/` | Deterministic URL threat parser and feature extractor (`urlThreatParser.js`). |
| `utils/` | Shared utilities for text parsing, attachment auditing, QR decoding, redirect unrolling, AES-256-GCM encryption, and activity tracking. |
