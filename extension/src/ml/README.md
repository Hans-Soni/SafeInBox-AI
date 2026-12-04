# `extension/src/ml/` — Local ONNX Inference Workers

Manages off-thread Web Workers for running bundled ONNX Runtime Web models locally.

## Files & Subfolders

| File / Subfolder | Purpose |
| --- | --- |
| `textMlWorker.js` | Web Worker loading `models/email-threat.onnx` and `models/email-vocab.json` via `onnxruntime-web` to score email text locally. |
| `textWorkerHost.js` | Offscreen host bridge coordinating requests and responses between the service worker and `textMlWorker.js` / `urlInferenceWorker.js`. |
| `workers/` | Subfolder housing the dedicated URL inference Web Worker (`urlInferenceWorker.js`). |
