# 🧩 `extension/` — Autonomous Manifest V3 Browser Extension

100% self-contained Manifest V3 browser extension for **Google Chrome, Microsoft Edge, and Brave**. Runs local ONNX Runtime Web neural networks and deterministic threat analyzers directly inside the browser with zero dependency on any backend server.

- **Microsoft Edge Add-ons Store**: [Install SafeInbox AI](https://microsoftedge.microsoft.com/addons/detail/safeinbox-ai-intelligen/mllelakmdelaiogdclohfjmlaakmegch)
- **Manual ZIP & Setup Guide**: [hans-soni.github.io/SafeInBox-AI](https://hans-soni.github.io/SafeInBox-AI/)

## 📄 Root Files & Subfolders
| File / Folder | Purpose |
| :--- | :--- |
| `manifest.json` | Manifest V3 configuration (`v1.0.2`), permissions (`activeTab`, `tabs`, `scripting`, `storage`, `offscreen`, `sidePanel`, `contextMenus`, `clipboardWrite`, `alarms`, `downloads`), and scoped webmail content scripts. |
| `sidepanel.html` | Native Browser Side Panel UI with 4 views (**Summary**, **URL Scanner**, **Context Scanning**, **Attachment Scanning**), Auth modal (including Passwordless Google 2-Min OTP), and **15-Day Security Digest** (with optional senior forwarding). |
| `welcome.html` | Onboarding & Welcome tour page with live threat simulator, account registration/login, Terms review, and authenticated user feedback. |
| `terms.html` | Full Terms & Conditions and Privacy Agreement page with consent logging. |
| `offscreen.html` | Hidden MV3 Offscreen Document hosting ONNX Web Workers for background URL & Email Text inference. |
| [`icons/`](./icons/README.md) | Extension PNG icons (16/48/128) and SVG brand logos. |
| [`models/`](./models/README.md) | Bundled quantized ONNX models (`url-threat.onnx`, `email-threat.onnx`) and WordPiece vocabulary. |
| [`vendor/`](./vendor/README.md) | Local ONNX Runtime Web WASM/JS binaries and `jsQR.js` decoder. |
| [`src/`](./src/README.md) | All extension source modules (background, content scripts, ML workers, UI controllers, analyzers). |
| [`tests/`](./tests/README.md) | 19 Node.js test suites (131 tests) verifying all extension pipelines. |
