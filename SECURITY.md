# Security Policy & Zero-Data-Retention Architecture

## Supported Versions
Only the latest commit on the `main` branch is actively supported and receives security patches.

## Core Security & Privacy Guarantees
1. **Structural Zero Data Retention (ZDR)**:
   - Request prompts and model responses are processed transiently in memory only.
   - The `relay_usage_logs` database table physically contains **zero** prompt/message/response columns.
   - Verify live schema and running commit at `/transparency` or `GET /api/v1/transparency`.
2. **Zero Response Injection**:
   - Upstream `/v1/*` API responses are streamed verbatim without payload modification.
3. **Encryption at Rest**:
   - All upstream API keys, OAuth tokens, refresh tokens, and proxy URLs are encrypted with AES-256-GCM (`MASTER_AES_KEY`).
   - All customer API keys are stored as salted SHA-256 hashes (`key_hash`).
4. **Secret Hygiene**:
   - No production credentials, keys, or `.env` files may be committed to Git. Automated `gitleaks` scanning runs on every push and pull request.

## Reporting a Vulnerability
Please **do not** open a public GitHub issue for security vulnerabilities.
Report vulnerabilities privately via email to `security@moliply.com` with steps to reproduce. We aim to acknowledge reports within 24 hours.
