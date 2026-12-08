# SafeInbox AI — Privacy Policy

**Effective Date:** December 3, 2026  
**Version:** 1.0.0  
**Architecture:** Local-First & Zero-Knowledge Cloud Sync

---

## 1. Overview & Core Privacy Commitment

SafeInbox AI is a browser security extension designed to detect phishing links, deceptive emails, QR-code phishing (quishing), and suspicious attachment traps. All core threat detection runs locally inside your browser using bundled ONNX Runtime Web neural networks and deterministic heuristics.

## 2. Data Processed Locally in Your Browser

- **Email & URL Inspection:** Email body text, sender headers, hyperlinks, QR targets, and attachment filenames are analyzed locally inside your browser. Raw email bodies are never permanently retained by SafeInbox AI servers.
- **Local Storage:** Scan caches (keyed by SHA-256 digests), user-labeled Safe/Threat feedback, and ephemeral session state are stored locally in `chrome.storage.local` and `chrome.storage.session`.
- **No Remote Code Execution:** All scripts, WebAssembly binaries, and ML models are bundled inside the extension package.

## 3. Optional Cloud Intelligence, Account Data & Zero-Knowledge Encryption

- **Authentication:** If you create an account, we store your email address, salted password hash, unique User Index ID, Terms consent timestamp, and ephemeral 6-digit OTP verification codes (which are immediately purged upon verification or expiration).
- **Zero-Knowledge Activity Logs:** When cloud synchronization is enabled, sensitive metadata (such as email subjects, sender addresses, URLs, and attachment filenames) is encrypted client-side using **AES-256-GCM** before leaving your browser.
- **Community Threat Defense:** Crowd-sourced threat consensus uses irreversible SHA-256 and Locality-Sensitive Hashing (LSH) fingerprints containing zero personal identity or raw message text.

## 4. 30-Day Rolling Retention & 15-Day Security Digest

Activity logs (emails viewed, URLs clicked, and attachment actions) and Security Audit Digest logs are saved for an automated **30-day rolling retention period**, after which records older than 30 days are permanently purged from our database. Every 15 days, your scheduled Security Digest email compiles and shares activity from the **last 15 days**.

## 5. Data Sharing & Third Parties

SafeInbox AI does **not** sell, rent, or trade user data, browsing history, or email metadata to advertisers, data brokers, or third parties. Data is transmitted strictly over encrypted HTTPS connections only to the SafeInbox AI backend APIs and your configured email delivery relay for 15-day digests and OTP verification.

## 6. Your Controls & Deletion

You can use local browser scanning offline, disable cloud sync, toggle or customize your 15-day digest schedule, sign out (which immediately clears local session data and cached tokens), or trigger a purge of your stored 15-day activity history at any time via the extension Side Panel or API.

---

SafeInbox AI Security Team • Contact: `safeinboxai@gmail.com`  
Developed by **Hans Soni** • Portfolio: [https://hans-soni.github.io/](https://hans-soni.github.io/)
