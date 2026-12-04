# `extension/src/ml/workers/` — URL ONNX Inference Worker

Isolates URL neural-network inference on a dedicated Web Worker thread so page and UI rendering never block.

## Files & Their Use

| File | Use |
| --- | --- |
| `urlInferenceWorker.js` | Loads `extension/models/url-threat.onnx` using `onnxruntime-web`, reuses typed tensor buffers (`float32 [1,32]` + `int32 [1,128]`), applies temperature scaling calibration, and returns a calibrated phishing/malware probability. |
