# `extension/vendor/` — Vendored Client-Side Runtime Libraries

Locally bundled third-party libraries required for 100% offline execution without remote CDN dependencies (Manifest V3 compliant).

## Files in This Folder

| File | Purpose |
| --- | --- |
| `jsQR.js` | Pure JavaScript QR code decoder used by `quishingDetector.js` when native `BarcodeDetector` is unavailable. |
| `ort.min.js`, `ort.all.min.js` | ONNX Runtime Web JavaScript bundles synced from `onnxruntime-web` via `npm run sync:onnx-runtime`. |
| `ort-wasm*.mjs`, `ort-wasm*.wasm`, `ort.wasm` | WebAssembly execution backends (standard, SIMD, threaded, JSEP) for local ONNX inference in browser workers. |
