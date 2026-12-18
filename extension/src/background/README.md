# ⚙️ `extension/src/background/` — Manifest V3 Service Worker

Central background orchestrator for SafeInbox AI.

## 📄 Files
| File | Purpose |
| :--- | :--- |
| `serviceWorker.js` | Configures `chrome.sidePanel`, manages SHA-256 URL & Email threat caches, routes offscreen ONNX inference, listens to `chrome.downloads.onCreated` (`recordBrowserDownload`) to score every downloaded attachment (`safety_score` 0–100 + timestamp), performs proactive Refresh Token Rotation, and compiles/dispatches the **15-Day Security Digest** (with optional senior email forwarding and 30-day local retention). |
