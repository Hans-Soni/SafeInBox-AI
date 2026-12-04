# `extension/src/ui/` — Extension UI Controllers & Styles

Controllers and stylesheets for the Side Panel (`sidepanel.html`), Welcome/Onboarding page (`welcome.html`), and Terms page (`terms.html`).

## Files in This Folder

| File | Purpose |
| --- | --- |
| `sidepanel.css` | Dark-theme stylesheet for `sidepanel.html` (tabs, risk gauges, evidence cards, modals, and developer credit bar). |
| `sidepanelController.js` | Main controller for `sidepanel.html` handling URL/email/attachment scans, webmail session sync, mail click history, feedback labeling, 15-day digest dispatch, and PBKDF2/OTP auth flows. |
| `terms.css` | Stylesheet for `terms.html`. |
| `termsController.js` | Handles Terms & Conditions consent recording locally and via optional backend sync. |
| `welcome.css` | Stylesheet for `welcome.html`. |
| `welcomeController.js` | Interactive controller for `welcome.html` powering the live threat simulator, feature tour, and Sign In / Sign Up / OTP authentication. |
