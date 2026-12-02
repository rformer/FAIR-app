# ADR-018 KMS release signing: the AWS SDK for Go v2, in releasegen only
Status: Accepted (Robert Former, 2026-11-20; F-012 T-06). Amendment 1 (the licence key, F-014 T-20) Accepted 2026-12-02.
Date: 2026-11-20

## Context
F-012 signs each release twice (design §3.3, OQ6):
- keylessly, with Sigstore;
- with a release key held in AWS KMS: ECDSA P-256, in a FIPS 140-validated HSM, in the shared-services account.

The KMS key's signatures let an air-gapped customer verify a release offline with `cosign.pub` alone.

cosign signs and attests the images itself (`--key awskms:///…`). The release manifest, `SHA256SUMS` and the profile packages are signed by `releasegen`. Those signatures must keep the format file keys already produce: base64 ASN.1 DER over SHA-256 (`profilepkg.Sign`). Then `releasegen verify`, the posture scanner and the offline verifier check them unchanged.

`internal/kmssign` therefore has to:
- call KMS `GetPublicKey` and `Sign` (message type DIGEST, `ECDSA_SHA_256`);
- authenticate as a sign-only role, assumed with the release workflow's GitHub OIDC token through STS `AssumeRoleWithWebIdentity`;
- use FIPS endpoints only, since GovCloud SCPs deny the others.

Three clients were weighed with the user on 2026-11-20:
- **The AWS SDK for Go v2**: only `service/kms`, `service/sts` and `credentials/stscreds`, without the `config` package and its SSO and IMDS providers.
- **An own minimal SigV4 client**: one signed KMS call and one unsigned STS call, standard library only. ADR-012 weighed this approach for S3 and rejected it, because we would maintain request signing ourselves.
- **Shelling out to `cosign sign-blob --key awskms://`**: no Go KMS code at all. But the design names `internal/kmssign`, so this needed a design change.

Facts as of 2026-11-20 (module proxy). The newest releases at least two weeks old were chosen:
- `github.com/aws/aws-sdk-go-v2/service/kms` v1.62.4, `service/sts` v1.51.8 and `credentials` v1.20.15, all released 2026-11-05.
- Minimum version selection then gives `aws-sdk-go-v2` v1.47.7 and `aws/smithy-go` v1.28.8, plus the SDK's internal modules (`internal/configsources`, `internal/endpoints/v2`, `internal/v4a`, `service/internal/accept-encoding`, `service/internal/presigned-url`).
- **Signing:** SigV4 uses Go's `crypto/hmac` and `crypto/sha256`, so it runs in the FIPS module when built with `GOFIPS140=v1.0.0`. The SDK's `internal/v4a` (SigV4a, ECDSA) is linked but never used for KMS or STS.
- **Where it is linked:** only `cmd/releasegen` imports `internal/kmssign`, and no service binary links the SDK (checked with `go list -deps ./cmd/...`). The service images, their SBOMs and their vulnerability scans are unchanged.

## Decision
Use the **AWS SDK for Go v2**: `service/kms`, `service/sts` and `credentials/stscreds` at the versions above. It is wrapped in `internal/kmssign`, so the rest of the code sees only `kmssign.API` (`GetPublicKey`, `Sign`), and tests use a fake.

`internal/kmssign` constrains it:
- **Key check:** `New` refuses any key whose spec is not `ECC_NIST_P256` or whose usage is not `SIGN_VERIFY`, before anything is signed.
- **Signature check:** every signature KMS returns is verified against the key's public half before it is returned. A wrong key or a corrupted answer therefore never becomes a release signature.
- **Credentials:** only a web identity token file (`AWS_WEB_IDENTITY_TOKEN_FILE`, the job's OIDC token) for the role `AWS_ROLE_ARN`. No access keys are read from the environment or from configuration files.
- **Endpoints:** both KMS and STS use their FIPS endpoints (`UseFIPSEndpoint`).
- **Format:** the output is exactly `profilepkg.Sign`'s: base64 DER plus a newline.

## Consequences
- `go.mod` gains the SDK modules listed above. Dependabot updates them with the other Go modules, and `govulncheck` covers them.
- `releasegen sign -kms KEY -region R` and `releasegen public` work in the release workflow (`.github/workflows/release-sign.yml`). Until the shared-services account and its key exist (F-012 T-12), they are exercised only against the fake in `internal/kmssign` tests.
- If the SDK has to be replaced, only `internal/kmssign.Client` changes.
- F-012 T-18 (2026-11-26): `cmd/accessctl` (just-in-time operator access, design §3.9) adds `service/ssoadmin` v1.52.4, `service/eks` v1.105.4 and `service/iam` v1.64.8, of the same SDK release as `service/kms` v1.62.4 (2026-11-05), so the core stays at v1.47.7. They are wrapped in `internal/accessctl` behind small interfaces with fakes in tests, with credentials only from the web identity token file and FIPS endpoints, as above. Only `cmd/accessctl` links them, and the SDK is linked only into `cmd/accessctl` and `cmd/releasegen` (`TestSDKLinkedOnlyIntoTools`, over `go list -deps ./cmd/...`).

## Amendment 1 (2026-12-01, F-014 T-20): the licence key
Status: Accepted (Robert Former, 2026-12-02)

**Context.** ADR-021 (F-014 OQ7) signs licences with a dedicated ECDSA P-256 key in KMS, never the release key, through this ADR's signer, so that no new SDK is linked; it leaves the key, its role and the signer's use for licences to this amendment. Two facts shape the role: `internal/kmssign` takes credentials only from a web identity token file (above), so the issuing principal must be a workflow with an OIDC token, not an operator's session; and a licence-issuing role must never be able to sign a release, nor the release workflow a licence.

**Decision.**
- **Key.** A second KMS key in the shared-services account, `alias/fair-license` (`infra/modules/license-signing`, wired in the `shared` root beside the release key): `ECC_NIST_P256`, `SIGN_VERIFY`, single region, 30-day deletion window, `prevent_destroy`, no grants. Its policy allows `kms:Sign` (`ECDSA_SHA_256` only), `GetPublicKey` and `DescribeKey` to its sign-only role alone and denies `kms:Sign` to every other principal, the release signer included; its administrators (`fair-license-key-admin` and the infrastructure role) manage it and never sign. The release key's policy already denies signing to everyone but the release signer, so neither signer can use the other's key.
- **Role.** `fair-license-signer` (`FAIR_LICENSE_ROLE_ARN`), may only `DescribeKey`, `GetPublicKey` and `Sign` with the licence key. It trusts only `sts:AssumeRoleWithWebIdentity` from the account's GitHub OIDC provider with audience `sts.amazonaws.com` and, by `StringEquals` (no wildcard), the subject `repo:<repository>:environment:licensing:job_workflow_ref:<repository>/.github/workflows/license-issue.yml@refs/heads/main` (the repository's subject template, `infra/github/oidc.tf`). The protected environment `licensing` (`infra/github`, `license_reviewers`: one to six required reviewers, no self-review, no admin bypass, protected branches only) makes each signing wait for a second person's approval. The repository is the shared root's `license_repository` (default this repository).
- **Signer.** Licences are signed with `releasegen sign -any -kms alias/fair-license -region R` through `internal/kmssign` unchanged (the same key-spec and signature checks); `releasegen public -kms alias/fair-license` gives the public half that `releasegen license key` adds to `internal/license/keys/keys.json` with its "issued until" date, and `releasegen license build` and `license file` make the licence and the file (`docs/formats/fair-license-file-v1.md`). Tests sign test licences with a throwaway PEM key through `releasegen sign -any -key`.

**Consequences.**
- No new module is linked; `internal/license`, which verifies, uses the standard library and `internal/releaseverify` alone.
- The licence-issuing workflow (`license-issue.yml`) and the record of issued licences are vendor operations outside this repository's tasks (F-014 out of scope); until the workflow exists in the `licensing` environment, nobody can assume the role. Until the key is created (an apply of the `shared` root, never from here) and its public key is shipped in `keys.json`, a release verifies no licence.
- The key is rotated as ADR-021 says: a new KMS key (a new alias target or a second module instance) whose public key ships one release before it signs; the old key stays in `keys.json` until every licence it signed has ended, and is disabled in KMS once its cutoff passes.
