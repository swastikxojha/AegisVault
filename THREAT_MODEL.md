# AegisVault threat model

## System and trust boundaries

The browser communicates with the app through the local TLS proxy. The app authenticates users, evaluates authorization, scans uploads, encrypts objects, writes SQLite metadata/audit events, and calls ClamAV and a separate PII redaction service on the private container network. The host, Docker engine, mounted data volumes, app process, redactor, and ClamAV service are trusted lab components. Document contents are untrusted. User accounts and bearer-link tokens can be compromised.

## Assets

- Document plaintext and encrypted object files.
- Application encryption key and TOTP secrets/recovery codes.
- Account credentials, session cookies, shares, and policy metadata.
- Audit events, signed checkpoints, backup archives, and incident exports.
- PII findings during analysis, the temporary plaintext redaction input, and the encrypted original/derivative document objects.

## Threats and controls

| Threat | Example | Controls | Validation |
|---|---|---|---|
| Unauthorized object access | Change a document ID in a request | Default-deny checks on each operation; scoped shares | Cross-user download tests |
| Credential attack | Password guessing or stolen password | Argon2, TOTP, one-use recovery codes, throttling | Bad-login, MFA, recovery tests |
| Malicious upload | Disguised file or antivirus test sample | Size/extension/signature checks, quarantine staging, ClamAV in Compose | Rejected upload tests; EICAR scanner test |
| Sensitive-data leak in derivative | Source PII survives in text, metadata, revisions, links, or image | Isolated DOCX worker, package safety limits, broad Word paragraph traversal, metadata/link/revision cleanup, selected-value output verification, OCR full-image redaction, derivative ClamAV scan | Redactor and app workflow tests |
| Redaction service compromise or resource exhaustion | Crafted DOCX exhausts OCR/model memory or exploits parser | Private network only, app-level ownership checks, 10 MiB/64 MiB package bounds, part count bound, strict supported-content policy, one serialized worker, CPU/memory caps, read-only non-root service | Compose config and package-validation tests |
| Incorrect/incomplete redaction | OCR or NLP misses an identity, or user leaves category unchecked | Masked review, explicit acknowledgement, selectable policy, visual output review and fail-closed verification of selected hits | Automated synthetic cases; detector recall remains unmeasured |
| Data exposure at rest | Read object directory or DB alone | Authenticated encryption of objects; key stored separately from object data | Ciphertext and tamper tests |
| Client key/link exposure | Key file or URL fragment is copied to another party | AES-GCM browser mode; key is not submitted to server; recovery key is exported | Browser tests encrypt, download/decrypt, and share via fragment |
| Share leakage | Reuse leaked or expired link | High-entropy token, hashed token storage, expiry/revocation/download limits | Expiry, revoke, and limit tests |
| Audit tampering | Edit, remove, or reorder events | Hash chain and signed checkpoints copied outside the database | Chain/checkpoint tamper tests |
| Backup poisoning | Modify a backup or insert unsafe paths | ZIP member allowlist, DB integrity check, decrypt/hash verification before restore | Restore roundtrip and rejection tests |
| Malicious administrator | Rewrite DB and local checkpoints | Out-of-band checkpoint copy can reveal divergence | External copy is operationally required; local app cannot make its host immutable |
| Denial of service | Large upload or login flood | Upload cap, login throttling, container resource boundaries | Oversize/throttle tests; resource limits remain deployment work |

## Residual risks

Server-side encryption means the app process and private redaction worker see plaintext during analysis; temporary worker files are removed at job completion, but host swap/disk and process-memory controls are platform dependent. Client-encrypted mode cannot use server-side antivirus, DLP, or redaction. DOCX redaction verifies detected selected strings and changed flagged image parts, but OCR/NER is probabilistic and cannot prove no PII remains. Unselected categories and unrecognized visual content can remain. The worker rejects unsupported embedded objects rather than scanning all file formats. Users holding the full share URL fragment can decrypt the file. ClamAV signatures can be stale. Local signed checkpoints are not independent until copied to separate controlled storage. Backups retain deleted data until backup retention expires. Local TOTP protects login but does not prevent phishing or session theft. The app is a course lab and has not received an independent security assessment.
