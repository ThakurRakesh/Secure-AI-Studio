# 2026-12-27 · Post-quantum cryptography, copyright page, Docker fixes

Branch `pqc-copyright` · version 2.2.0

## Problem

- The studio used only classical algorithms. Sealed secrets and signatures could be recorded now and broken later by a quantum computer.
- There was no copyright page that had to be accepted before use.
- The Docker image could not be built (restore ran before the shared build props were copied). Once built, it could not be reached: Kestrel bound to `127.0.0.1:11435` from `appsettings.json`.

## Solution

| Area | Code changes |
| :--- | :--- |
| PQC keys | `Security/PqcCrypto.cs`: `PqcKeyStore` (ML-KEM-1024 + ML-DSA-87 seeds sealed with AES-256-GCM; policy Prefer / Require / Off), `PqcSecretProtector` (`pqc1:` hybrid secrets, reads old values) |
| Wiring | `ServiceCollectionExtensions`: key store singleton, `PqcSecretProtector` as `ISecretProtector`, `Studio:Pqc` options |
| Share records | `Workspace/ProtectedShares.cs`: ML-DSA-87 `.sig` per record, verified on every open; record must match its token |
| Config | `Security/ConfigProtector.cs`: `pqc:` values, `CLMS_PQC_SEED`; CLI `key pqc-seed`, `protect --pqc`, `reveal pqc:` |
| DLL locks | `Security/IntegrityGuard.cs`: ML-DSA-87 manifest signature next to ECDSA; `CLMS_INTEGRITY_MLDSA_PUBLIC_KEY` |
| API / UI | `GET /studio/crypto/pqc`, PQC block in `/studio/crypto/settings`, status card in `security.js` |
| Copyright | `Domain/Common/CopyrightNotice.cs` (one text), public `GET /copyright`, web screen with Accept / Exit and footer link, WPF `CopyrightWindow` (+ © Terms button), `clms copyright` |
| Docker | `10.0-resolute` images (OpenSSL 3.5.5), `Studio__Pqc__Policy=Require`, props copied before restore, `Kestrel__Endpoints__Http__Url=http://+:5000` |
| Tests | `PqcAndCopyrightTests.cs`: 9 tests covering round-trips, tampering, restart, wrong master key, policies, `pqc:` config, dual-signed releases, signed shares, copyright page |

```mermaid
flowchart LR
  MK[Master key] -->|HKDF| SK[Seal key] --> PK[(pqc.key<br/>AES-256-GCM sealed seeds)]
  PK --> KEM[ML-KEM-1024]
  PK --> DSA[ML-DSA-87]
  KEM -->|fresh secret| H[HKDF-SHA-384<br/>KEM secret + master-derived key]
  MK --> H
  H --> AES[AES-256-GCM] --> S["pqc1: sealed secret"]
  DSA --> SIG[Share record .sig] --> V{Verify on open}
  V -->|ok| OK[Link works]
  V -->|edited| NF[404 invalid link]
  R[Release folder] --> E[ECDSA P-384 sig]
  R --> M[ML-DSA-87 sig]
  E & M --> G{Start-up check} -->|any fails| X[Refuse to start, exit cleanly]
```

## Impact

- With native PQC (OpenSSL 3.5, the Docker image), secrets are hybrid ML-KEM-1024 + AES-256-GCM, and share records and releases carry ML-DSA-87 signatures.
- On older hosts nothing breaks: the studio uses AES-256-GCM and HMAC and says so on screen; `Require` refuses to start instead.
- The copyright page is the first screen until accepted, on web and desktop.
- Docker now builds and runs. Checked: image built (bcxcore self-test passed in the build), container healthy, `/copyright` public, `/studio/crypto/pqc` reports both algorithms active with policy Require.
- Tests: 200 passing on the host (OpenSSL 3.0 fallback), with OpenSSL 3.5 (native PQC), and inside the `sdk:10.0-resolute` container.

## Screenshots

| | |
| :---: | :---: |
| ![Copyright page](../images/v2/14-copyright.png) | ![Post-quantum status](../images/v2/15-post-quantum.png) |
