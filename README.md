[README.md](https://github.com/user-attachments/files/36622899/README.md)
# Secure CI/CD Pipeline (DevSecOps)

A GitHub Actions pipeline that blocks leaked secrets, vulnerable code and insecure infrastructure before deployment, and releases only signed, verified container images through a manual approval gate.

![All gates green, publish signed, deploy waiting for approval](docs/images/13a-approval-gate-waiting.png)

## Pipeline

```mermaid
flowchart LR
  PR[Pull request] --> G1[Gitleaks<br/>secrets]
  PR --> G2[Semgrep<br/>SAST + custom rules]
  PR --> G3[Trivy fs<br/>dependencies]
  PR --> G4[Checkov<br/>Terraform, Dockerfile, workflows]
  PR --> G5[Trivy image<br/>+ smoke test]
  PR --> G6[pytest<br/>security regression tests]
  G1 & G2 & G3 & G4 & G5 & G6 --> M{Branch protection:<br/>all 6 required checks}
  M --> P[Publish exact scanned image to GHCR<br/>Cosign keyless signature + SBOM attestation]
  P --> A{production environment:<br/>manual approval}
  A --> D[Re-verify signature, smoke test,<br/>promote digest to :production]
  D -.-> R[Rollback workflow:<br/>signed digests only, approval required]
```

Every scanner uploads SARIF to GitHub's **Security → Code scanning** tab, so findings are visible on pull requests as well as in the run logs.

## What I did

- **Planted realistic flaws** in a containerised Flask notes API (DevNotes): vulnerable dependencies, a leaked test secret, SQL injection, template injection, command injection, unsafe YAML deserialisation, debug mode, a root-user Dockerfile, insecure Terraform (public S3 bucket, SSH open to the internet), and an over-permissive pipeline identity (`permissions: write-all` and an AWS OIDC role that any GitHub repository could assume, with admin rights).
- **Exploited them myself first**: template injection returned `49`, SQL injection returned another user's private note, command injection ran `whoami` on the server, and an unsafe-YAML payload executed `id` on my own machine during testing.
- **Integrated five scanners into GitHub Actions** (secrets, SAST, dependencies, IaC, container) with SARIF results in the Security tab, and showed the build failing on every finding.
- **Remediated everything, one category per commit**, and enforced least privilege until the pipeline passed. I wrote custom Semgrep rules where the scanners had blind spots, and security regression tests that replay each attack.
- **Added release controls**: branch protection with no admin bypass, a smoke test, publishing to GHCR, keyless Cosign signing with an SBOM attestation, a manual approval gate that re-verifies the signature, and a rollback workflow that refuses unsigned images.
- **Mapped the attack paths to MITRE ATT&CK** and wrote a before/after security report.

## Results

| Measure | Before | After |
|---|---|---|
| Open code-scanning alerts | **5,081** | *see [screenshot 09](docs/images/)* |
| Secrets in Git history (Gitleaks) | 3 | **0** (rotated; 3 historical fingerprints recorded) |
| SAST findings (Semgrep) | 16 | **0** (159 rules, including 8 custom) |
| Vulnerable dependencies (Trivy fs) | 33 (1 CRITICAL, 11 HIGH) | **0** |
| Terraform (Checkov) | 25 failed / 14 passed | **0 failed / 75 passed**, 6 justified skips |
| Dockerfile (Checkov) | 3 failed / 28 passed | **0 failed / 65 passed** |
| Workflows (Checkov) | `write-all` flagged | **0 failed / 243 passed**, 1 justified skip |
| Container image | 1.51 GB, Python 3.8 (EOL), Debian 12, 429 packages, **root** | **199 MB**, Python 3.15, Debian 13, ~88 packages, **uid 10001** |
| Fixable HIGH/CRITICAL in image | 235 CRITICAL / 3,290 HIGH alerts | **0** |
| Security regression tests | none | **11 passing** |

Full details: [Security report](docs/SECURITY-REPORT.md) · [ATT&CK mapping](docs/MITRE-ATTACK.md) · [Baseline findings](docs/findings-before.md)

## Evidence

| | |
|---|---|
| ![Baseline attacks](docs/images/01a-baseline-attacks.png) **Baseline:** template injection, a leaked token used to write data, SQL injection reading every user's notes | ![5,081 alerts](docs/images/03a-security-tab-5081.png) **Baseline Security tab:** 5,081 open alerts |
| ![Custom rule closes a gap](docs/images/05b-detection-gaps.png) **Detection gap:** my custom Semgrep rule caught the low-entropy `SECRET_KEY` that Gitleaks missed | ![Cosign verify](docs/images/12-cosign-verify.png) **Signature and SBOM attestation verified** for the published digest |
| ![Rejected release](docs/images/14-rejected-release.png) **A green, signed build rejected** at the approval gate | ![Direct push refused](docs/images/17a-gh013-direct-push-refused.png) **Direct push to `main` refused** by branch protection |

More screenshots, in story order, are in [`docs/images/`](docs/images/).

## Key design decisions

- **Report vs gate.** Each scanner uploads *all* findings to the Security tab, then a separate gate fails only on what blocks a release (HIGH/CRITICAL, fixable). Visibility and policy are kept apart.
- **Ship exactly what was scanned.** The image built in the scan job is saved and handed to the publish job, never rebuilt.
- **Sign by digest, verify before every deploy.** The deploy and rollback jobs re-check the Cosign signature against this repository's `main` workflow identity. They don't trust the publish job.
- **Deny by default.** `permissions: {}` at the top of the workflow, per-job scopes, `persist-credentials: false`, and every action pinned to a full commit SHA (enforced in the repository settings).
- **Controls nobody can bypass.** Branch protection has an empty bypass list, and the production environment does not allow admin bypass.
- **Exceptions are documented and expire.** Every Checkov skip carries a written reason, Gitleaks ignores only exact rotated fingerprints, and the one Trivy exception has an expiry date.

## Detection gaps I found

The scanners passed or missed several real problems. I found these by hand, and covered each one:

| Gap | How I covered it |
|---|---|
| Gitleaks missed the low-entropy `SECRET_KEY` | Custom Semgrep rule `devnotes-hardcoded-credential` |
| Checkov did not flag an OIDC trust policy that **any GitHub repository** could assume (tested in both `jsonencode` and `aws_iam_policy_document` form) | Custom Semgrep HCL rules in `.semgrep/terraform-oidc.yml`, run on every push |
| Nothing flagged actions referenced by mutable tags, the weakness behind the March 2026 trivy-action compromise | SHA pinning, enforced by the repository setting "Require actions to be pinned to a full-length commit SHA" |
| `/import` had **no authentication at all**, a flaw I hadn't planted | Found while writing tests; fixed and covered by `test_import_requires_auth` |
| A green pipeline had never actually *started* the app | Smoke test that runs the built image, checks `/health`, and asserts uid 10001 |
| Trivy reported setuptools from the base image's SBOM, although it isn't installed | Verified with `pip list` and `import setuptools`, then recorded as an expiring exception |

## Scope and limitations

- **Terraform is scanned and validated (`terraform validate`), but not applied.** No AWS resources were created.
- **"Deployment" means promoting a verified digest to the `:production` tag in GHCR, plus a smoke test on the runner.** No live cloud service is involved.
- I'm the only maintainer, so required PR approvals are set to 0 and *prevent self-review* is off. On a team, both would be enabled for separation of duties.
- The leaked secret was a fake test token created for this lab. It has been rotated, and the app now loads secrets only from the environment.

## Run it yourself

Prerequisites: Docker, Python 3.15+, and optionally Gitleaks, Semgrep, Trivy, Checkov and Cosign.

```bash
git clone https://github.com/GilbertUzege/secure-cicd-devsecops.git
cd secure-cicd-devsecops

# Secrets come from the environment only - generate throwaway ones
export SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_hex(32))")
export API_TOKEN=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")

# Tests
python3 -m venv .venv && source .venv/bin/activate
pip install -r app/requirements.txt pytest
python -m pytest -v tests/

# Container
docker build -t devnotes .
docker run --rm -p 8000:8000 -e SECRET_KEY -e API_TOKEN devnotes
curl localhost:8000/health

# The same gates as CI
gitleaks git --redact
semgrep scan --metrics=off --config p/python --config p/flask --config .semgrep/ app/ terraform/
trivy fs --scanners vuln --severity HIGH,CRITICAL app/
checkov -d . --framework terraform dockerfile github_actions --quiet --compact
```

Verify that the production image was signed by this repository's pipeline:

```bash
IMAGE=ghcr.io/gilbertuzege/secure-cicd-devsecops
DIGEST=$(docker buildx imagetools inspect "$IMAGE:production" --format '{{json .Manifest}}' | jq -r .digest)
cosign verify "$IMAGE@$DIGEST" \
  --certificate-identity "https://github.com/GilbertUzege/secure-cicd-devsecops/.github/workflows/devsecops.yml@refs/heads/main" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
```

## Repository layout

```
.
├── app/                    Flask API (remediated), config from environment, pinned requirements
├── tests/                  Security regression tests (one per attack)
├── terraform/              AWS infrastructure: private encrypted bucket, least-privilege OIDC role
├── .semgrep/               Custom rules: Flask flaws, hard-coded credentials, OIDC trust
├── .github/
│   ├── workflows/
│   │   ├── devsecops.yml   Scan gates → publish + sign → approval → deploy
│   │   └── rollback.yml    Verified, approved rollback to a signed digest
│   └── dependabot.yml      Weekly updates for actions, pip and the base image
├── Dockerfile              Slim, digest-pinned, non-root, healthcheck, gunicorn
├── .dockerignore  .gitleaksignore  .trivyignore
└── docs/
    ├── SECURITY-REPORT.md  Before/after report
    ├── MITRE-ATTACK.md     Attack-path mapping
    ├── findings-before.md  Baseline scan results
    └── images/             Evidence screenshots
```

## Tech stack

GitHub Actions · Docker / GHCR · Terraform · Gitleaks · Semgrep · Trivy · Checkov · Cosign / Sigstore · Python (Flask, pytest, gunicorn)

---
Built by **Gilbert Uzege** as part of a hands-on cybersecurity portfolio.
