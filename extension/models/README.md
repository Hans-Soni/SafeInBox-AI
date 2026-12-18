# 🧠 `extension/models/` — Bundled ONNX Neural Network Models

Pre-trained, calibrated ONNX models bundled directly inside the extension so URL and email phishing inference runs locally in sub-millisecond latency with zero cloud dependency.

## 📄 Files
| File | Size | Architecture & Metrics |
| :--- | :--- | :--- |
| `url-threat.onnx` | 194.2 KB | Inception Multi-Scale Character CNN (`k=2,3,5,7`) + SE attention + Temperature Scaling (`T=1.0586`). Trained on 2,067,567 URLs; **91.76% accuracy, 0.9749 ROC-AUC**. |
| `email-threat.onnx` | 4.64 MB | Multi-Scale n-gram CNN (`k=2,3,4,5`) + SE attention (256 channels) + Temperature Scaling (`T=1.0656`). Trained on 101,359 emails; **96.17% accuracy, 0.9945 ROC-AUC**. |
| `email-vocab.json` | 343 KB | WordPiece token-to-ID vocabulary used by `textMlWorker.js` to encode email text into fixed-length transformer tensors. |
