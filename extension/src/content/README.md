# `extension/src/content/` — Content Scripts & In-Page Styles

Injected scripts and CSS for webmail providers (`mail.google.com`, `outlook.live.com`, `outlook.office.com`, `mail.yahoo.com`) and general web pages.

## Files in This Folder

| File | Purpose |
| --- | --- |
| `contentScript.js` | Scoped webmail inspector that extracts opened email metadata, links, attachments, and QR images, and renders 3 synchronized in-page security banners (URL Security, Email Content & Spoofing, Attachments & Quishing). |
| `urlLinkScanner.js` | General webpage link scanner (excluded from webmail hosts) using Shadow DOM badges/tooltips for hovered or inspected page links. |
| `webmailScanner.css` | Stylesheet for the in-page webmail security banners rendered inside Gmail, Outlook, and Yahoo. |
