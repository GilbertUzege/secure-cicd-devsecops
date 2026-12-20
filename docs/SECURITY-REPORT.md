# Security Report: DevNotes Secure CI/CD Pipeline

**Author:** Gilbert Uzege · **Period:** 16–20 December 2026 · **Repository:** `GilbertUzege/secure-cicd-devsecops`

## 1. Scope and method

**In scope**
- `app/`: the DevNotes Flask API (source code and Python dependencies)
- `Dockerfile` and the built container image
- `terraform/`: AWS infrastructure (S3 bucket, security group, GitHub OIDC deploy role)
- `.github/workflows/`: the pipeline itself and its identity (`GITHUB_TOKEN` permissions, third-party actions)

**Method**
1. Plant realistic flaws, then **exploit them manually** to confirm impact.
2. Run each scanner **by hand**, triage the output, and record the baseline (`docs/findings-before.md`).
3. Automate the scanners in GitHub Actions, with SARIF reported to the Security tab, and confirm that **every gate fails** on the baseline.
4. Remediate **one category per commit**, verifying each fix locally and in the pipeline.
5. Add release controls (signing, approval, rollback, branch protection) and **test them with negative cases**.

**Tools and versions** (pinned in the workflow; binaries checksum-verified)

| Purpose | Tool |
|---|---|
| Secret scanning (full Git history) | Gitleaks 8.21.2 |
| SAST | Semgrep 1.189.0 (`p/python`, `p/flask`, plus 8 custom rules) |
| Dependency scanning (SCA) | Trivy 0.69.3, filesystem mode |
| IaC / Dockerfile / workflow scanning | Checkov 3.4.15 |
| Container scanning and SBOM | Trivy 0.69.3, image mode |
| Signing and attestation | Cosign 3.1.7 (keyless, Sigstore) |
| Tests | pytest 9.2.0 |

Trivy is deliberately pinned to **0.69.3**, a version listed as known-safe after the March 2026 supply-chain compromise of Trivy releases and trivy-action tags.

**Out of scope or simulated**
- Terraform is scanned and validated but **not applied**, so no AWS resources exist.
- "Deployment" is **promotion of a verified digest to `:production` in GHCR plus a smoke test** on the runner, not a live service.
- No dynamic testing (DAST) of a deployed environment.

## 2. Executive summary

The baseline project had **5,081 open code-scanning alerts**, a committed secret, five exploitable code flaws, a 1.51 GB root-running image on an end-of-life base, and an AWS deploy role that **any repository on GitHub could assume with administrator rights**. After remediation, every gate passes with **zero blocking findings**. Every release is signed, its SBOM is attested, and it can reach production only through a protected branch, six required checks and a manual approval that re-verifies the signature. Testing also exposed **six scanner blind spots**, including the most dangerous flaw in the project (the open OIDC trust policy), each of which I covered with a custom rule, a test or an enforced setting.

## 3. Findings and remediation

| # | Finding | Severity | Detected by | Remediation | Verified by |
|---|---|---|---|---|---|
| F1 | Hard-coded `API_TOKEN` and `SECRET_KEY` in `config.py`; token baked into the image with `ENV`; present in 3 commits, including a "deleted" one | High | Gitleaks (token), custom Semgrep rule (`SECRET_KEY`), `docker inspect` | Secrets loaded from the environment and **fail closed**; values rotated; `ENV` removed; 3 historical fingerprints recorded in `.gitleaksignore` | Gitleaks "no leaks found"; old token returns **401**; `test_missing_secret_fails_closed` |
| F2 | SQL injection in `GET /notes` (CWE-89) | Critical | Semgrep (registry and custom) | Parameterised query | `test_sql_injection_returns_nothing` |
| F3 | Server-side template injection in `/greet` (CWE-1336) | Critical | Semgrep | JSON response; no template built from input | `test_template_injection_not_evaluated` |
| F4 | OS command injection in `/ping` (CWE-78) | Critical | Semgrep | Endpoint **removed** (not needed) | `test_ping_endpoint_removed` |
| F5 | Unsafe YAML deserialisation in `/import` (CWE-502); confirmed RCE (`id` executed during testing) | Critical | Semgrep | `yaml.safe_load` plus schema and size validation | `test_yaml_python_object_rejected` |
| F6 | `/import` had no authentication (not planted; found while writing tests) | High | Unit tests | Token check with `hmac.compare_digest` | `test_import_requires_auth` |
| F7 | Flask debug mode on `0.0.0.0` (CWE-489) | High | Semgrep | Debug off, loopback only for local development; gunicorn in production | `test_debug_mode_off` |
| F8 | Vulnerable dependencies: 33 CVEs (1 CRITICAL, 11 HIGH), including unused `requests`/`urllib3` | High | Trivy fs | Upgraded to patched pins; **removed** the 2 unused libraries (15 of the 33 findings) | Trivy fs: 0 |
| F9 | Image: EOL `python:3.8` full base (Debian 12.7, 429 packages), runs as root, `ADD .` copied `.git`/`.venv`, no healthcheck | High | Trivy image, Checkov (`CKV_DOCKER_2/3/4`) | `python:3.15-slim` pinned by digest; `apt-get upgrade` at build; uid 10001; `COPY app/` plus `.dockerignore`; healthcheck; gunicorn | Trivy image: 0 fixable HIGH/CRITICAL; Checkov 65/0; smoke test asserts uid 10001 |
| F10 | Public S3 bucket (`public-read` ACL, public access block off), no encryption, versioning, logging or lifecycle | High | Checkov (13 checks) | Public access block on, ACLs disabled, TLS-only policy, KMS with rotation, versioning, logging, lifecycle | Checkov 75/0 |
| F11 | SSH and the app port open to 0.0.0.0/0; unrestricted egress | High | Checkov | No SSH (SSM Session Manager); app port from the load balancer only; egress limited to 443 | Checkov 75/0 |
| F12 | OIDC deploy role assumable by **any GitHub repository**, with `Action "*"` on `Resource "*"` | Critical | Checkov (permissions only); **trust policy missed by every scanner** | Trust limited to `repo:GilbertUzege/secure-cicd-devsecops:environment:production` with `aud`; three least-privilege statements | Checkov 75/0; custom Semgrep OIDC rule: 1 finding before, 0 after |
| F13 | Pipeline `permissions: write-all`; actions pinned to mutable tags | High | Checkov (`CKV2_GHA_1`); tags not flagged | `permissions: {}` plus per-job scopes; SHA pins (enforced in repository settings); `persist-credentials: false`; Dependabot | Checkov workflows 243/0 |

## 4. Before and after metrics

| Measure | Before | After |
|---|---|---|
| Open code-scanning alerts | 5,081 | *Fill in from Security tab `is:open` (screenshot 09)* |
| Closed code-scanning alerts | 0 | *Fill in from Security tab `is:closed` (screenshot 09)* |
| Gitleaks | 3 leaks | No leaks found |
| Semgrep | 16 findings (157 rules) | 0 findings (159 rules on app + Terraform) |
| Trivy fs | 33 (1 C / 11 H / 19 M / 2 L) | 0 |
| Checkov: Terraform | 25 failed / 14 passed | 0 failed / 75 passed / 6 skipped |
| Checkov: Dockerfile | 3 failed / 28 passed | 0 failed / 65 passed |
| Checkov: workflows | 1 failed (`write-all`) | 0 failed / 243 passed / 1 skipped |
| Trivy image (Security tab) | 235 CRITICAL / 3,290 HIGH | 0 fixable HIGH/CRITICAL |
| Image size | 1.51 GB (388 MB content) | 199 MB (47.9 MB content) |
| OS packages | 429 (Debian 12.7) | ~88 (Debian 13.8) |
| Runtime user | root (`uid=0`) | `uid=10001(app)` |
| Command injection impact (before the code fix) | ran as root | ran as uid 10001 (defence in depth) |
| Tests | 0 | 11 (5 failed against the vulnerable code, 11 pass after fixes) |
| Pipeline jobs passing | 0 of 5 | 6 of 6 gates, plus publish and approved deploy |

**Release controls tested**

| Test | Result |
|---|---|
| `cosign verify` and `verify-attestation` on a published digest | Passed (claims valid, Rekor log entry, certificate chain) |
| Verify an unsigned image (the base image digest) | Refused: no signatures found |
| Deployment without approval | Run pauses: "waiting for review" |
| Reject a green, signed release (run #15) | Production unchanged |
| Roll back v2 (`1576c49a…`) to v1 (`805bd420…`) | Succeeded, reason and requester recorded |
| Roll back to an unsigned digest, even with approval | Failed at signature verification; production unchanged |
| Direct push to `main` | Refused (GH013: PR required, 6 of 6 checks expected) |
| Dependency upgrade (Python 3.15) through a PR | All 10 checks passed; publish and deploy skipped on the PR; merged by rebase |

## 5. Detection gaps

| Gap | Why it was missed | Compensating control |
|---|---|---|
| Low-entropy `SECRET_KEY = "dev-flask-secret-please-change"` | Gitleaks' generic rule relies on entropy | Custom Semgrep rule `devnotes-hardcoded-credential` |
| OIDC trust with no `sub`/`aud` condition | Checkov 3.4.15 has no check for a missing subject condition (tested in both `jsonencode` and `aws_iam_policy_document` form) | Custom Semgrep HCL rules (`terraform-oidc.yml`) in the SAST gate |
| Actions pinned to mutable tags | No Checkov check for SHA pinning | Repository setting requiring full-length SHA pins |
| `/import` unauthenticated | Missing authorisation isn't a pattern SAST recognises | Regression test |
| App never started in CI | Scanners and unit tests don't run the image | Smoke test in the container job, deploy job and rollback job |
| setuptools CVE reported from the base image's SBOM | Trivy trusts third-party SBOM metadata | Verified absent; expiring `.trivyignore` entry |
| Kernel CVEs in the old full base image | Image scanners report every package | Triaged as unreachable (containers share the host kernel); removed with the slim base |

Lesson: a clean scan is not proof of safety. Every tool here had a blind spot that mattered.

## 6. Accepted risks

| Item | Reason | Review |
|---|---|---|
| `CKV_AWS_144`: no cross-region replication | Artifacts can be rebuilt from Git | Revisit if artifacts become non-reproducible |
| `CKV2_AWS_62`: no S3 event notifications | No consumer; access audited through CloudTrail and access logs | n/a |
| `CKV2_AWS_5`: security group not attached in this module | Attached by the compute module | n/a |
| `CKV_AWS_109`, `CKV_AWS_111`, `CKV_AWS_356` on the KMS key policy | In a key policy, `"*"` means "this key"; account-root administration is the AWS default that prevents an unmanageable key | n/a |
| `CKV_GHA_7` on `rollback.yml` | Rollback builds nothing; the input only selects an already-signed digest, which is regex-validated and passed through `env:` | n/a |
| 3 fingerprints in `.gitleaksignore` | Fake lab token, rotated; fingerprints match only those exact historical findings | Permanent (history is immutable) |
| `CVE-2025-47273` in `.trivyignore` | Verified false positive (package not installed) | **Expires 2027-03-31** |
| Required approvals 0; self-review allowed | Single maintainer | Enable both on a team |
| Trivy 0.69.3 while newer versions exist | Pinned to a known-safe version after the 2026 compromise | Upgrade through a reviewed PR |

## 7. Lessons learned

1. **Missing trailing newlines silently broke security controls twice.** `echo >>` merged lines in `.gitignore` (disabling two ignore rules) and in `.gitleaksignore`. Check controls with `git check-ignore -v` and `cat` rather than assuming they work.
2. **Secrets hide in more places than the obvious file**: a commented-out `ENV` line, compiled `.pyc` caches, the Docker build context, image layers and Git history. That's why rotation comes first.
3. **Technical debt becomes security debt.** Flask 2.0.1 crashed on Python 3.14; upgrading the libraries then broke the Python 3.8 image build. Dependencies and runtime have to move together.
4. **A broken pipeline is worse than a red one.** When the build step failed, nothing was scanned. I learned to tell "failed on findings" (only the gate fails) apart from "pipeline broken" (earlier steps fail or are skipped).
5. **Know which artifact a digest refers to.** Verifying the base-image digest returned "no signatures found", which was correct, but for the wrong image.
6. **The first push to GHCR was denied** at the manifest upload. After checking the package access settings, re-running only the failed job succeeded, without a new commit.
7. **Queued production changes are serialised.** Triggering several rollbacks at once caused superseded pending runs to be cancelled ("a higher priority waiting request exists"). Identical run names made the queue hard to read, so I added `run-name` with the target digest and reason.
8. **A rollback target must be the last version that was actually in production**, not just any signed image. Every deployment now records the previous digest.
9. **Closing a Dependabot PR by mistake can't be undone.** I replaced it with my own PR, which also aligned the test runtime with the image's Python version, and merged it through branch protection.
10. **Controls that admins can bypass are only recommendations.** I removed admin bypass from both the environment and the ruleset.
