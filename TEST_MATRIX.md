# Security test matrix

| Area | Scenario | Expected result | Automated coverage |
|---|---|---|---|
| Identity | Unauthenticated API call | 401 | Yes |
| Identity | Wrong password repeated | Throttled after threshold | Yes |
| MFA | Missing/valid TOTP | Deny/allow | Yes |
| MFA | Recovery code reuse | First succeeds, second denied | Yes |
| Authorization | Other user guesses object ID | 403 | Yes |
| Sharing | Named share, revoke, bearer download limit | Permit then deny | Yes |
| Upload | Wrong extension/content, DLP match | Reject | Yes |
| Encryption | Inspect storage and alter ciphertext | No plaintext at rest; tamper rejected | Yes |
| Client encryption | Browser AES-GCM upload, key export, decrypt, and share via URL fragment | Server stores ciphertext; recipient decrypts only with key | Playwright E2E |
| Versioning | Restore older version | New version contains restored bytes | Yes |
| Audit | Tamper with signed checkpoint | Signature verification fails | Yes |
| Backup | Remove object then restore archive | Original data recovers | Yes |
| Deployment | Compose service and secret configuration | Compose config validates; app, proxy, and scanner run healthy | Runtime verified on Docker Desktop/WSL2 |
| Browser | Keyboard navigation, responsive behavior, complete UI journeys | No blocking usability/accessibility defect | Not yet automated |
| Scanner | ClamAV service detects canonical 68-byte EICAR in Compose | Upload rejected with HTTP 422 | Runtime verified; ClamAV healthy |
| Scanner fallback | Development-only fallback recognizes canonical EICAR and accepts harmless text | EICAR rejected; ordinary text accepted | Pytest |
| Redaction access | Only owner/admin; client-encrypted and non-DOCX source requests are rejected | Deny unsupported or unauthorized processing | Pytest + runtime |
| Redaction detection | Names/emails/phones/PAN across paragraphs, tables, headers, and footers | Findings returned; values masked by default; no raw values in audit | Redactor unit + app API tests |
| Redaction output | Selected categories masked or pseudonymized into separate encrypted derivative | Source bytes remain unchanged; derivative excludes selected values | Redactor unit + app API tests |
| Redaction images | OCR-detected identity-like image | Entire image replaced; media format valid; output image part differs | Redactor unit |
| Redaction package safety | Embedded executable/data content, unsafe ZIP paths, oversized package | Reject before creating a derivative | Redactor unit + service validation |
| Redaction parser hardening | Duplicate ZIP members and excessive decoded image dimensions | Reject before derivative creation | Redactor unit |
| Redaction provenance | Review source and derivative history | Counts, selected types, hashes, mode, threshold, and pinned engine recorded | App API test |
| Redaction deployment | Private worker health and security settings | Worker healthy, no host port, non-root/read-only, capped resources | Compose runtime inspection |

Run `python -m pytest -q` for the application API suite and `python -m pytest -q -c redactor/pytest.ini redactor/tests` for the isolated PII redaction engine. The local container stack is exercised through HTTPS, health, login/CSRF, harmless upload, and ClamAV EICAR rejection.
