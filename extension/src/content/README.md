# 🌐 `extension/src/content/` — Webmail & Page Content Scripts

Injects scoped in-page security protection into supported webmail clients and optional general browsing link checks.

## 📄 Files
| File | Purpose |
| :--- | :--- |
| `contentScript.js` | Runs exclusively on `mail.google.com`, `outlook.live.com`, `outlook.office.com`, and `mail.yahoo.com`. Extracts only the active email message body, renders the **3 synchronized security banners** (URL Security + Redirect Unroller, Email Text + DMARC/Spoofing + Manipulation Radar, Attachments + Quishing QR), intercepts flagged link clicks, and logs email opens, URL clicks, and attachment interactions. |
| `webmailScanner.css` | Stylesheet for the 3 in-page webmail security banners, risk badges, attachment chips, and warning modals. |
| `urlLinkScanner.js` | Opt-in link scanner for non-webmail websites (asks user `"Always Inspect"` / `"Leave It"` per domain; webmail domains are strictly excluded). |
