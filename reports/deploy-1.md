# Deploy-1: auth-service

## Changes
- F1: the image exited with "uvicorn: not found". The venv is now built at `/app/.venv`, the path it runs from.
- README: "First-time setup in a container" (`python init_db.py`).
- CI: after `docker build`, the workflow now runs the image twice: `uvicorn --version`, then `import app.main` (creating
  `PROMETHEUS_MULTIPROC_DIR` first, as the CMD does; without it the import fails with FileNotFoundError).

## Checks (local image `auth-service:deploy1`, 432 MB)
- Launcher: pass. App import: pass. `init_db.py` imports and runs in the image (run with `--network none`, so no database).
- Unit tests: 72 passed, 90 skipped. The skipped tests need PostgreSQL and were pointed at a closed port on purpose,
  because they drop and recreate tables in the shared dev server.
- The CI workflow itself has not run (nothing pushed).

## Open (not changed)
- `init_db.py` exits 0 when it fails; check for "Database initialization completed successfully."
- `init_db.py` prints `DATABASE_URL`, including the password.
