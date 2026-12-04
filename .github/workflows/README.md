# `.github/workflows/` — GitHub Actions Workflows

Automated CI/CD pipelines for testing and Google Cloud Run deployment.

## Files in This Folder

| File | Purpose |
| --- | --- |
| `ci.yml` | Runs Node.js frontend tests (`npm test`) and Python backend tests (`pytest backend/tests -v`) on push and pull requests. |
| `deploy-cloud-run.yml` | Builds the backend Docker image, pushes to Artifact Registry, and deploys to Google Cloud Run with Secret Manager secrets (`SAFEINBOX_SECRET_KEY`, `SAFEINBOX_APPS_SCRIPT_SECRET`). |
