# 💻 `extension/src/` — Extension Source Code

Modular JavaScript & CSS source tree powering background orchestration, scoped webmail DOM inspection, local ONNX inference, security utilities, and UI controllers.

## 📂 Subfolders
| Subfolder | Purpose |
| :--- | :--- |
| [`background/`](./background/README.md) | MV3 Service Worker (`serviceWorker.js`) handling scan routing, caching, `chrome.downloads` scoring, and 15-day digests. |
| [`content/`](./content/README.md) | Scoped Webmail Tri-Banner injector (`contentScript.js`), general-site scanner (`urlLinkScanner.js`), and banner CSS. |
| [`email/`](./email/README.md) | Deterministic email header/body analyzer (`emailTextAnalyzer.js`) and URL extractor (`urlCandidateExtractor.js`). |
| [`ml/`](./ml/README.md) | Offscreen text ML worker (`textMlWorker.js`, `textWorkerHost.js`) and [`workers/`](./ml/workers/README.md) (`urlInferenceWorker.js`). |
| [`ui/`](./ui/README.md) | Side Panel, Welcome page, and Terms & Conditions controllers and stylesheets. |
| [`url/`](./url/README.md) | URL parser, IDN homograph detector, and lexical threat heuristics (`urlThreatParser.js`). |
| [`utils/`](./utils/README.md) | Attachment analyzer, Quishing QR detector, Redirect unroller, Zero-Knowledge crypto, and Activity tracker. |
