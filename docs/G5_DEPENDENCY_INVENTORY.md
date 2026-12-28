# CyberSentinel Edge — G5 Dependency Inventory

## Python Dependencies
- **Shared core** (`packages/cybersentinel_core/pyproject.toml`): `pydantic>=2.7,<3.0`.
- **Backend & worker** (`backend/requirements.txt`, 19 range-pinned direct requirements): `fastapi`, `uvicorn[standard]`, `pydantic`, `pydantic-settings`, `email-validator`, `sqlalchemy`, `alembic`, `psycopg[binary]`, `argon2-cffi`, `PyJWT`, `python-multipart`, `duckdb`, `pyarrow`, `numpy`, `pandas`, `scikit-learn`, `httpx`, `pytest`, `ruff`.
- **Lockfile gap:** Python dependencies are currently upper/lower-bounded in `backend/requirements.txt` rather than hash-pinned in a compiled lockfile (`pip-compile` / `uv.lock`). Transitive resolution is therefore tracked by `pip-audit` in CI (advisory report).

## Frontend / npm Dependencies
- **Lockfile:** `frontend/package-lock.json` (committed; installed via `npm ci` in CI).
- **Direct runtime (6):** `@tanstack/react-query`, `lucide-react`, `react`, `react-dom`, `react-router-dom`, `zod`.
- **Direct dev (12):** `@testing-library/jest-dom`, `@testing-library/react`, `@types/react`, `@types/react-dom`, `@vitejs/plugin-react`, `autoprefixer`, `jsdom`, `postcss`, `tailwindcss`, `typescript`, `vite`, `vitest`.

## Automated Inventory
- CycloneDX 1.5 JSON SBOMs are generated from `backend/requirements.txt` (direct requirements) and `frontend/package-lock.json` (full lockfile) by `scripts/release_manifest.py sbom` and uploaded by `.github/workflows/supply-chain.yml`.
- Dependabot (`.github/dependabot.yml`) checks `pip`, `npm`, and `github-actions` weekly.
