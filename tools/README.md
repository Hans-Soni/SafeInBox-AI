# `tools/` — Build, Packaging, Asset & ML Training Utilities

Developer CLI scripts for runtime syncing, store packaging, visual asset generation, and training the bundled ONNX models.

## Files & Subfolders

| File / Subfolder | Purpose |
| --- | --- |
| `check-email-demo.js` | Runs deterministic smoke checks against `extension/tests/fixtures/email-samples.json`. |
| `generate-store-assets.py` | Generates Chrome Web Store & Edge Add-ons promotional tiles and 1280×800 screenshots in `dist/store-assets/`. |
| `ml_common.py` | Shared PyTorch/ONNX training utilities (Focal Loss, temperature scaling calibration, metrics). |
| `package-extension.js` | Validates `extension/manifest.json` runtime paths, excludes tests/docs/nested zips, and builds `dist/safeinbox-ai-extension-v<version>.zip`. |
| `sync-onnx-runtime.js` | Copies `onnxruntime-web` JS and WASM files from `node_modules` into `extension/vendor/`. |
| `ml_text/` | Training, dataset, and evaluation pipeline for `extension/models/email-threat.onnx`. |
| `ml_url/` | Training, feature extraction, and ONNX export pipeline for `extension/models/url-threat.onnx`. |
