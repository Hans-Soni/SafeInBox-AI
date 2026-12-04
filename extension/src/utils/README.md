# `extension/src/utils/` — Shared Extension Security & Crypto Utilities

Reusable client-side utilities shared across background, content, and UI contexts.

## Files in This Folder

| File | Purpose |
| --- | --- |
| `activityTracker.js` | Bounded FIFO activity logger (`email_opens`, `url_clicks`, `attachment_actions`) with 15-day retention trimming and optional encrypted backend sync. |
| `attachmentAnalyzer.js` | Audits attachment filenames for double-extension traps, RTLO Unicode cloaking, zero-width characters, executables/scripts, disk images, macro Office files, and password-protected archives. |
| `cryptoUtils.js` | Client-side Web Crypto utilities for PBKDF2 password hashing and Zero-Knowledge AES-256-GCM encryption/decryption. |
| `quishingDetector.js` | Scans candidate email images using native `BarcodeDetector` and `jsQR.js` to decode QR codes and flag malicious quishing targets. |
| `redirectUnroller.js` | Offline-capable shortlink detector and multi-hop redirect parameter unroller with circular redirect protection. |
| `textParser.js` | Normalizes/sanitizes email HTML/text (with >1 MB truncation), extracts headers/cues, and builds fixed-length WordPiece tensors. |
