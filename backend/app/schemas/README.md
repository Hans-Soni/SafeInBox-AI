# 📐 `backend/app/schemas/` — Pydantic v2 Validation Schemas

Strict input sanitization, regex validation, and typed response models.

## 📄 Files
| File | Purpose |
| :--- | :--- |
| `__init__.py` | Re-exports schema classes. |
| `auth.py` | `UserSignUp`, `UserSignIn`, `PasswordChangeRequest`, `OTPRequestResponse`, `OTPVerifyRequest`, `GoogleOTPRequest` / `GoogleOTPResendRequest` / `GoogleOTPVerifyRequest`, `TokenResponse`, and password complexity validators. |
| `url_scan.py` | `URLScanRequest` and `URLScanResponse` (including unrolled redirect chains). |
| `email_scan.py` | `EmailScanRequest` and `EmailScanResponse` (spoofing, manipulation radar, attachments, QR findings). |
| `activity.py` | `EmailOpenCreate`, `AttachmentActionCreate`, `BatchActivitySyncRequest`, and response schemas. |
| `digest.py` | `EmailRecordItem`, `UrlClickItem`, `AttachmentActionItem` (with `safety_score`), and `DigestSendRequest` (with optional `senior_email`). |
| `feedback.py` | `FeedbackRequest` and `FeedbackResponse` (supporting `URL`, `TEXT`, `GENERAL`). |
| `community.py` | `CommunityIntelResponse` for Tier-1/Tier-2 threat consensus lookups. |
