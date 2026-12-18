# 🎨 `extension/src/ui/` — Extension UI Controllers & Stylesheets

Powers the Side Panel, Welcome/Onboarding page, and Terms & Conditions consent flow.

## 📄 Files
| File | Purpose |
| :--- | :--- |
| `sidepanelController.js` | Controls all 4 Side Panel views (Summary, URL Scanner, Context Scanning, Attachment Scanning), Auth modal (Sign-In, Sign-Up, 30-day Password Rotation, Passwordless Google 2-Min OTP, 15-day session expiry), and **15-Day Security Digest** (preview, send, optional senior forwarding). |
| `sidepanel.css` | Dark cyber-defense stylesheet for `sidepanel.html`. |
| `welcomeController.js` | Controls `welcome.html` live threat simulator, Terms review, Sign-In / Sign-Up / Google 2-Min OTP auth, reactive `chrome.storage.onChanged` sync, and authenticated user feedback submission. |
| `welcome.css` | Glassmorphic Midnight Navy & Sunset Peach stylesheet for `welcome.html`. |
| `termsController.js` | Handles `terms.html` consent submission and audit timestamp display. |
| `terms.css` | Stylesheet for `terms.html`. |
