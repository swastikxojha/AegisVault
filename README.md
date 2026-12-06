# AegisVault

AegisVault is a local-first secure document platform and security engineering lab. It combines application, database, operating-system/container, and cloud-security concepts in one integrated system. It is designed for isolated course demonstrations and controlled testing with synthetic files and accounts.

## Capabilities

- Browser interface and documented API; Argon2 password hashing, role checks, signed HTTP-only sessions, same-site cookies, CSRF protection, TOTP MFA with single-use recovery codes, and IP/account login throttling.
- Default-deny document authorization with owner and explicit named-recipient permissions, classifications, expiring/revocable grants, and administrative policy simulation.
- Quarantined upload flow, file size/type/content validation, synthetic DLP rules, EICAR test detection in local fallback mode, and ClamAV daemon scanning in the container deployment (required/fail closed there).
- Integrated private PII analysis and redaction for DOCX files: regex/contextual/NER detection, Indian and international identifiers, OCR review of embedded images, selective masking or synthetic pseudonymization, metadata cleanup, package verification, and encrypted derivative documents with provenance. The original remains unchanged; raw findings are not stored in audit records.
- Fernet authenticated encryption for stored files; version history and restore; integrity checks before download.
- Optional browser AES-GCM private mode with per-file recovery-key export and share links that carry the key only in the URL fragment. In this mode the server stores opaque ciphertext and cannot apply its ClamAV or DLP checks.
- Anonymous high-entropy bearer links with expiry, permission and download-limit checks; named-recipient shares require sign-in.
- Privacy-conscious hash-chained audit events, signed checkpoint export/verification, alerts, user containment, incident evidence JSON export, retention actions, consistent SQLite snapshots, encrypted-object backups, and verified restore.
- Read-only non-root container, localhost-only published port, dropped Linux capabilities, ClamAV service, CI tests, dependency audit, and CycloneDX SBOM artifact generation.

## Run on Windows

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:AEGIS_ADMIN_PASSWORD = 'Use-A-Unique-Long-Password'
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

For the direct local server, open <http://127.0.0.1:8000>. HTTPS on <https://localhost:8443> is provided by the Compose deployment below. On first start the `admin` account uses `AEGIS_ADMIN_PASSWORD`, or the development-only fallback `AegisDemo!ChangeMe2026` if it is unset. Change the fallback before sharing the lab. The app generates a Fernet key at `data/.key` if `AEGIS_SECRET` is unset. Protect this key: losing it makes stored files and backups unreadable. Do not change it without a key rotation/migration.

## Container deployment

Copy `.env.example` to `.env`, then set `AEGIS_ADMIN_PASSWORD` to a unique password and set `AEGIS_SECRET` from `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. Do not reuse the sample key or password. Then run:

```powershell
docker compose up --build
```

The Caddy TLS reverse proxy binds to localhost on port 8443 and forwards to the private app network; the app waits for ClamAV and the private PII redactor. ClamAV image initialization/signature updates can take several minutes. The container requires the scanner and fails closed if it is unavailable. Data persists in named Docker volumes. The initial admin password and Fernet key are the values in `.env`; keep that file private and backed up. The redaction worker has no published host port and runs separately as a non-root, read-only service with OCR and language models installed. This setup is still a course lab, not an internet-facing production deployment: it has no public DNS/ACME configuration, managed secret store, external identity provider, or provisioned immutable audit sink.

## Tests and checks

```powershell
python -m compileall -q app.py tests
python -m pytest -q
python -m pytest -q -c redactor/pytest.ini redactor/tests
docker compose config
docker compose up --build -d
pip-audit -r requirements.txt
pip-audit -r redactor/requirements.txt
cyclonedx-py environment --of JSON --output-file sbom.json
docker compose exec -T redactor python -m pip freeze --all | cyclonedx-py requirements - -o redactor/sbom.json
```

API docs are available at <https://localhost:8443/docs> while running. The redaction workflow is available on eligible server-encrypted DOCX documents through **PII review**. It shows masked findings by default, supports a one-time reveal in the current review, lets the owner select categories and output style, and creates a separately encrypted derivative. The source and derivative show provenance and detection counts.

## Security boundaries and limitations

- Optional browser client-side encryption is implemented with AES-GCM. In that mode, keys stay with the client and opaque ciphertext is stored by the server; the client inspection checks are limited and do not replace ClamAV or server DLP. The normal server-encryption workflow sends plaintext to the app before server-side encryption. Passkeys, hardware-backed key management, multi-tenant organization boundaries, device posture, and statistical anomaly scoring are not implemented. TOTP MFA is implemented.
- Locally, if `AEGIS_CLAMD_HOST` is unset, the scanner fallback detects only the standard EICAR test string; it is not general antivirus. The provided Compose deployment uses ClamAV and `AEGIS_CLAMAV_REQUIRED=1`.
- Each document/version uses an independent Fernet data key wrapped by the master key ring. Admin rotation adds a new active wrapping key and rewraps live document/version and MFA keys; previous keys remain available for old backups and recovery. The key ring is local to the data directory and must be protected/backed up separately; there is no managed KMS/HSM or key-retirement workflow.
- Browser-encrypted mode does not provide server-side content scanning. The browser applies a small local text-pattern check before encryption; this is not an antivirus substitute. Keep only safe, locally inspected files in this mode. Recovery-key JSON and share-link fragments are secrets: store/share them carefully.
- Audit chaining detects record edits when the trusted chain head is retained; a database administrator could rewrite all rows. Signed checkpoints can be exported and verified separately, but there is no provisioned immutable log sink.
- Signed audit checkpoints use a key derived from the application encryption key. Copy checkpoints to separately controlled storage; the application itself does not provide an immutable off-host log sink.
- Backups contain the database and encrypted document objects but intentionally exclude the master key ring. Preserve `.key`, `.keyring.json`, and `AEGIS_SECRET` custody separately. Restore validates database integrity and object decryption/hash before replacing the database and restoring object files. A pre-restore database snapshot is retained.
- Retention removes live objects and revokes shares; prior backups are not purged and complete physical erasure is not claimed.
- The policy engine is intentionally simple and explainable, not a formally verified policy language. Policy simulation is advisory and records the simulated decision.
- Redaction currently accepts DOCX up to 10 MiB and 64 MiB expanded. It rejects embedded workbooks/objects, charts, diagrams, macros, and active content instead of claiming to sanitize those formats. Custom XML data, external links, document properties, thumbnails, and tracked deleted text are removed from a derivative. The OCR image detector fully replaces an image only when the OCR/context signals are detected; image redaction can be disabled by the user, and OCR can miss information. Always review both the detection report and resulting file. Selected categories are transformed; unselected categories can remain. Client-encrypted documents cannot be analyzed by the server. Pseudonyms are synthetic and document-scoped, not a reversible identity vault. This is a strong lab workflow, not a guarantee of complete anonymization.

## Demonstration flow

1. Create two synthetic users and upload a harmless sample document.
2. Show ciphertext on disk, DLP behavior, and scanner result.
3. Create a recipient share and a bearer link; test expiry, revocation, and download limits.
4. Create a new version and restore an earlier version.
5. Generate failed login alerts, simulate an access policy, and contain a test account.
6. Verify audit integrity, export incident evidence, create a backup, remove a test object, and restore it.
7. Present CI, dependency-audit, SBOM, container settings, test results, and remaining limitations.
8. Upload a synthetic DOCX containing names, email/phone/identifiers in body, tables, headers, footers, and a scanned identity-like image; inspect masked findings, create a derivative, and verify source preservation, selected-value removal, image cleanup, metadata scrubbing, and provenance.

Use only owned lab systems and fabricated data. The app is not intended for public exposure without a security review and production deployment controls.
