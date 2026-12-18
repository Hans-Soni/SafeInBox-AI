# 📦 `extension/vendor/` — Local Runtime & QR Decoder Libraries

Third-party client-side binaries bundled locally to satisfy Manifest V3 Content Security Policy (`'self' 'wasm-unsafe-eval'`) with zero remote code loading.

## 📄 Files
| File(s) | Purpose |
| :--- | :--- |
| `ort.min.js` / `ort.all.min.js` / `ort.wasm` | ONNX Runtime Web JavaScript loader & core runtime (synced from `onnxruntime-web` via `tools/sync-onnx-runtime.js`). |
| `ort-wasm*.mjs` / `ort-wasm*.wasm` | SIMD and threaded WebAssembly execution backends for local ONNX inference inside Web Workers. |
| `jsQR.js` | Pure-JavaScript QR code decoder used offline by `quishingDetector.js` when native `BarcodeDetector` is unavailable. |
