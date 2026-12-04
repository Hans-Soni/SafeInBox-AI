# `backend/app/schemas/` — Pydantic v2 Request & Response Schemas

Strongly typed data validation and serialization contracts for all FastAPI routes.

## Files in This Folder

| File | Purpose |
| --- | --- |
| `__init__.py` | Marks `schemas` as a Python package. |
| `activity.py` | Schemas for email opens, URL clicks, attachment actions, and batch sync payloads. |
| `auth.py` | Schemas for signup, signin, OTP verification, refresh tokens, password rotation, and Terms consent. |
| `community.py` | Schemas for Tier 1 canonical skeleton and Tier 2 LSH community threat signals. |
| `digest.py` | Schemas for 15-day security digest requests, responses, history, and schedule preferences. |
| `email_scan.py` | Schemas for email scan requests, DMARC/SPF/DKIM auth verdicts, manipulation radar, attachments, and QR findings. |
| `feedback.py` | Schemas for health responses and user Safe/Threat feedback submissions. |
| `url_scan.py` | Schemas for URL scan requests, risk breakdowns, and unrolled redirect chains. |
