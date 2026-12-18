# ⚡ `extension/src/ml/workers/` — URL ONNX Web Worker

Dedicated Web Worker executing character-level URL phishing inference.

## 📄 Files
| File | Purpose |
| :--- | :--- |
| `urlInferenceWorker.js` | Loads `url-threat.onnx` via `onnxruntime-web`, encodes parsed URL character tensors + lexical features using zero-allocation `TypedArray` reuse, applies Temperature Scaling (`T=1.0586`), and returns calibrated URL threat scores (~0.78ms latency). |
