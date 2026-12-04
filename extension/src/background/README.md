# `extension/src/background/` — Manifest V3 Service Worker

Runs the extension's persistent background event coordinator in Manifest V3, bridging content scripts, UI pages, local storage, and optional cloud sync.

## Files & Their Use

| File | Use |
| --- | --- |
| `serviceWorker.js` | Routes scan requests from webmail/UI pages, caches URL/email results by SHA-256 hash, manages the offscreen ONNX document, registers right-click context menus and 15-day alarms, purges ephemeral email data on tab close/navigation, and enforces HTTPS for optional cloud sync. |
