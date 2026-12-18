# ⚙️ `.github/workflows/` — CI/CD Pipelines

Automated GitHub Actions workflows for verifying tests and deploying the FastAPI backend to Google Cloud Run.

## 📄 Files
| File | Trigger | Purpose |
| :--- | :--- | :--- |
| `ci.yml` | Push / Pull Request to `main` | Installs Node.js & Python dependencies, runs all **131 frontend extension tests** (`npm test`), synthetic email demo checks, and all **109 backend pytest suites**. |
| `deploy-cloud-run.yml` | Manual / Push to `backend/` | Builds `backend/Dockerfile`, pushes the container image to Google Artifact Registry, and deploys `safeinbox-api` / `safeinbox-ai` to Google Cloud Run with Secret Manager bindings (`SAFEINBOX_DATABASE_URL`, `SAFEINBOX_SECRET_KEY`, `SAFEINBOX_APPS_SCRIPT_URL`, `SAFEINBOX_APPS_SCRIPT_SECRET`). |
