# `extension/src/ml/workers/` — URL ONNX Inference Worker

## Files in This Folder

| File | Purpose |
| --- | --- |
| `urlInferenceWorker.js` | Dedicated Web Worker that loads `models/url-threat.onnx` via `onnxruntime-web` and runs sub-millisecond calibrated inference on URL feature and character-ID tensors. |
