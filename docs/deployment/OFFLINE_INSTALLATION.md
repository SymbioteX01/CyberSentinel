# CyberSentinel Edge — Offline Installation & Bundle Verification

## Bundle Format: `cybersentinel_offline_bundle_v1`

Use `scripts/offline_bundle.py` to generate and strictly verify a deterministic SHA-256 manifest before deploying in a disconnected environment.

```bash
# On the connected staging host (after exporting images with `docker save`):
python scripts/offline_bundle.py build /path/to/bundle --app-version 2.0.0-alpha --profile offline

# On the disconnected target host (BEFORE running `docker load` or Compose):
python scripts/offline_bundle.py verify /path/to/bundle
```

`verify` rejects:
- Missing or malformed `manifest.json`
- Unsupported manifest format versions
- Missing files, byte-size mismatches, or SHA-256 mismatches
- Unexpected extra files not listed in the manifest
- Path traversal (`..`), absolute paths, backslashes, drive letters, and symlinks

> **Security Limitation:** SHA-256 manifests verify *integrity* against accidental corruption or modification relative to a trusted manifest. Cryptographic *publisher authenticity* signing (GPG / Sigstore) is **not** implemented yet.

## Loading & Starting Offline

```bash
docker load -i /path/to/bundle/images/cybersentinel-images.tar
cp /path/to/bundle/config/.env.example .env
# Edit .env with strong unique secrets (fail-closed validation rejects dev defaults in production)

docker compose \
  -f infrastructure/docker/docker-compose.yml \
  -f infrastructure/docker/docker-compose.offline.yml \
  --profile app --profile sandbox up -d
```

See [DEPLOYMENT_ARCHITECTURE.md](DEPLOYMENT_ARCHITECTURE.md) for resource profile selection.
