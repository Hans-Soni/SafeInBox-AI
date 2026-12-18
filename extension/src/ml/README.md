# 🧠 `extension/src/ml/` — Local ONNX Inference Hosts & Text Worker

Runs SafeInbox AI's bundled ONNX neural networks inside isolated Web Workers / Offscreen documents so the browser UI never freezes.

## 📄 Files & Subfolders
| File / Folder | Purpose |
| :--- | :--- |
| `textWorkerHost.js` | Offscreen document bridge receiving `RUN_URL_INFERENCE` and `RUN_EMAIL_TEXT_INFERENCE` messages from `serviceWorker.js` and managing worker lifecycles. |
| `textMlWorker.js` | Dedicated Web Worker that loads `email-threat.onnx` & `email-vocab.json`, tokenizes email text via WordPiece, runs calibrated ONNX inference (`T=1.0656`), and returns combined threat risk. |
| [`workers/`](./workers/README.md) | Dedicated URL ONNX inference Web Worker (`urlInferenceWorker.js`). |
