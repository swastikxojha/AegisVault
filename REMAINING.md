# AegisVault completion checklist

Status tracks the implementation in this repository. **Implemented** means code and automated coverage exist; it does not mean a production deployment has been independently audited.

## Completed in the lab build

- [x] Account roles, Argon2 password hashing, sessions, CSRF checks, failed-login alerts.
- [x] Default-deny ownership and named-recipient access, bearer sharing, expiry, revocation, download limits.
- [x] Upload allowlist, content checks, DLP rules, quarantine staging, ClamAV in Compose (required/fail-closed), EICAR-only development fallback.
- [x] Server-side authenticated encryption, integrity verification, document versions and restore.
- [x] Hash-chained audit log, verification, alerts, account containment, incident evidence export, policy simulation.
- [x] Consistent database snapshot, encrypted-object backup, restore validation, retention workflow.
- [x] Non-root/read-only container configuration, local-only port binding, CI tests, dependency audit, SBOM artifact.

## External review and infrastructure-dependent follow-ups

- [x] MFA enrollment, TOTP challenge at login, one-time recovery codes, and failed-login throttling.
- [x] Integrated DOCX PII review and redaction worker: contextual/regex/NER detection, Indian identifiers, table/header/footer coverage, embedded-image OCR, selective masking/pseudonymization, metadata cleanup, revision removal, strict package validation, output verification, ClamAV scan, encrypted derivatives, and redaction provenance.
- [x] Redaction service is an isolated private Compose service with no host-published port, non-root identity, read-only filesystem, dropped capabilities, CPU/memory limits, package-size limits, and a health check.
- [x] Redaction UI review workflow, masked-by-default findings, explicit one-time reveal, category selection, confidence threshold, image toggle, confirmation step, and source-preserving derivative creation.
- [x] Redaction regression coverage: source integrity, body/table/header/footer content, metadata scrubbing, selected categories, OCR image redaction, active/embedded content rejection, and app-level authorization/audit/provenance behavior.
- [x] Live HTTPS redaction workflow against the running Compose stack: upload, default-masked analysis, derivative creation, ClamAV acceptance, source preservation, PII removal, history lookup, and UI asset delivery.
- [x] Worker package defenses also reject duplicate ZIP members and fail closed when decoded images exceed the pixel limit.
- [x] Container dependency audit is clean; worker Pillow 13.0.0 is installed, worker SBOM is captured from the built runtime image, and deployment checks confirm non-root, read-only, all capabilities dropped, and no host-published worker port.
- [x] Standard custom XML package parts are stripped from redaction input/derivatives; active or embedded executable/data parts remain fail-closed.
- [x] Root and worker test collection are isolated; root suite uses `pytest.ini` and redactor suite has `redactor/pytest.ini`.
- [x] Browser AES-GCM private mode with locally issued recovery-key file, session-only key use, ciphertext-only server storage, and share keys kept in the URL fragment.
- [ ] Independent review of the client-encryption threat model and key-link handling; server-side malware/DLP scanning is intentionally unavailable for opaque ciphertext. The automated browser flow passes, but expert review is still needed.
- [x] Per-document data encryption keys are envelope-wrapped by a rotating master-key ring; key rotation and backup recovery are tested.
- [ ] Move keyring custody outside the application data volume to a managed KMS/HSM, define key retirement, and test disaster recovery of the complete keyring.
- [x] Signed audit checkpoints can be exported and verified against a chain prefix.
- [x] HTTPS audit-sink replication adapter is implemented; tests reject missing/unsafe sink configuration.
- [ ] Configure and test a separately controlled immutable sink; this needs an external destination and credentials.
- [x] Local TLS reverse proxy with strict security headers; deployment requires explicit secrets in `.env`.
- [x] Versioned SQLite schema migrations, concurrent audit-writer validation, backup restore drills, and operational metrics endpoint.
- [x] UI controls for document version restore and MFA enrollment.
- [x] UI workflows for policy simulation, incident evidence export, backup restore, key rotation, sink replication, and operational metrics.
- [x] Browser-based end-to-end smoke test is included and wired into CI.
- [x] Manual browser smoke test: sign-in, upload, version-history control, security center, and policy simulation.
- [x] Playwright Chromium end-to-end tests execute locally, including client-encrypted upload, decrypt, and share flow.
- [ ] Complete a formal accessibility review (keyboard/screen-reader review and WCAG assessment are not represented by the current automated smoke test).
- [x] Build and launch the Docker/ClamAV/Caddy stack locally. Runtime checks pass for Linux containers, ClamAV health, HTTPS health, admin session/CSRF login, harmless upload, and canonical EICAR rejection. This validates the lab configuration on this machine only.
- [x] `pip-audit` reports no known vulnerabilities in declared app and redactor requirements; CycloneDX SBOMs are generated as `sbom.json` and `redactor/sbom.json`.
- [x] Threat model and test matrix are documented.
- [ ] Independent security review (requires a qualified reviewer).
- [ ] Expand format support beyond DOCX (PDF, spreadsheet, and image-only document pipelines) only with format-specific content and metadata verification.
- [ ] External redaction quality evaluation against a labeled multilingual corpus; OCR/NLP detection is probabilistic and must be measured for precision/recall before claiming a level of completeness.

## Deliberate boundaries

- Hardware-backed/cloud KMS, external identity-provider federation, device posture, separately controlled immutable audit storage, and production multi-tenancy require infrastructure and review beyond this local course project. The project should not claim these capabilities unless they are integrated and tested.
- A passing test suite is evidence for the tested cases only; it is not proof that the application is vulnerability-free.
