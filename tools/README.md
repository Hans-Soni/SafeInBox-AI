# 🛠️ `tools/` — Build, Packaging, Asset & ML Training Utilities

Contains Node.js and Python utilities for syncing ONNX Runtime binaries, packaging store-ready ZIPs, running synthetic demo checks, generating store promotional graphics, and training the ONNX models.

## 📄 Files & Subfolders
| File / Folder | Purpose |
| :--- | :--- |
| `check-email-demo.js` | CLI verification script (`npm run check:email-demo`) testing synthetic PayPal phishing and benign email fixtures against the analyzer. |
| `generate-store-assets.py` | Pillow script generating 1280×800 screenshots and 440×280 / 1400×560 promotional tiles for Chrome Web Store & Edge Add-ons. |
| `ml_common.py` | Shared Python ML helpers (metrics, dataset loading, calibration, and ONNX export utilities). |
| `package-extension.js` | Validates `extension/manifest.json` (MV3 + all declared paths) and builds `dist/safeinbox-ai-extension-v<version>.zip` (`npm run package:extension`). |
| `sync-onnx-runtime.js` | Automatically copies `onnxruntime-web` WASM/JS files into `extension/vendor/` during `npm install` (`postinstall`). |
| [`ml_text/`](./ml_text/README.md) | Email Text Threat CNN training, WordPiece vocabulary builder, and ONNX export scripts. |
| [`ml_url/`](./ml_url/README.md) | URL Threat Character Inception CNN training, evaluation, and ONNX export scripts. |
