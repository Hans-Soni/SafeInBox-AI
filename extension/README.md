# `extension/` — Browser Extension Package (Manifest V3)

Root directory for the **SafeInbox AI** Manifest V3 browser extension (compatible with Google Chrome, Microsoft Edge, and Brave).

## Files in This Folder

| File / Subfolder | Purpose |
| --- | --- |
| `manifest.json` | Manifest V3 configuration defining permissions, content scripts, service worker, Side Panel, and Content Security Policy. |
| `sidepanel.html` | Native Chrome/Edge Side Panel UI for Summary, URL Scanner, Context Scanning, Attachment Scanning, Mail Click History, and 15-Day Digest controls. |
| `welcome.html` | Onboarding & Welcome tour page with feature walkthrough, live threat simulator, and authentication modal. |
| `terms.html` | Terms & Conditions and Privacy Agreement page with consent recording support. |
| `offscreen.html` | Offscreen document host used by the service worker to run local ONNX Runtime Web inference workers. |
| `icons/` | Toolbar, manifest, and UI brand icons (`16px`, `48px`, `128px` PNGs and SVGs). |
| `models/` | Bundled ONNX threat detection models (`url-threat.onnx`, `email-threat.onnx`) and tokenizer vocabulary (`email-vocab.json`). |
| `src/` | All extension JavaScript and CSS source modules (background, content scripts, UI controllers, ML workers, parsers, utilities). |
| `tests/` | Node.js unit and end-to-end test suites for all client-side modules. |
| `vendor/` | Local vendored runtime assets (`onnxruntime-web` JS/WASM binaries and `jsQR.js`). |
