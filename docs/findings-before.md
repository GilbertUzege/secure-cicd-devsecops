# Baseline scan results (before remediation)

## 1. Local scans (run by hand)

| Scanner | Scope | Findings | Exit code |
|---|---|---|---|
| Gitleaks | Git history | 3 leaks (config.py + Dockerfile in 2 commits) | 1 |
| Semgrep (registry + custom) | app/ | 16 findings | 1 (with --error) |
| Trivy fs | app/requirements.txt | 33 total (1 CRITICAL, 11 HIGH, 19 MEDIUM, 2 LOW); 12 at HIGH+ | 0 (report) / 1 (HIGH+ gate) |
| Checkov | terraform/ | 25 failed, 14 passed | 1 |
| Checkov | Dockerfile | 3 failed, 28 passed | 1 |
| Trivy image | devnotes:vulnerable | TOTALS_HERE | 0 (report) / 1 (gate) |

Image size: SIZE_HERE

## 2. GitHub Security tab - baseline pipeline run

| Tool | Open alerts | Notes |
|---|---|---|
| Gitleaks | 3 | config.py + Dockerfile in two commits (incl. "deleted" web commit) |
| Semgrep | 16 | registry + custom rules; custom rule caught low-entropy SECRET_KEY |
| Checkov | 29 | 25 Terraform + 3 Dockerfile + 1 workflow (CKV2_GHA_1 write-all) |
| Trivy | ~5,033 | 235 CRITICAL, 3,290 HIGH; mostly base-image OS packages incl. unreachable kernel headers |
| **Total** | **5,081** | |

## 3. Terraform triage (25 findings, 8 root causes)

| Group | Checks | Root cause | Planned action |
|---|---|---|---|
| A. Planted flaws (16) | CKV_AWS_53, 54, 55, 56, CKV2_AWS_6 | Public access block disabled | Fix |
| | CKV_AWS_20 | public-read ACL | Fix |
| | CKV_AWS_24 | SSH open to 0.0.0.0/0 | Fix |
| | CKV_AWS_62, 63, 286-290, 355, CKV2_AWS_40 | IAM Action "*" / Resource "*" | Fix (least privilege) |
| B. Hardening (6) | CKV_AWS_21, 145, 18, CKV2_AWS_61, CKV_AWS_23, 382 | Versioning, KMS, logging, lifecycle, rule descriptions, egress | Fix |
| C. Accepted (3) | CKV_AWS_144, CKV2_AWS_62, CKV2_AWS_5 | Replication, event notifications, SG attachment | Skip with written justification |
| D. Missed by Checkov | - | OIDC trust has no sub/aud condition | Fix manually |

## 4. Detection gaps (found manually)

- Gitleaks missed low-entropy SECRET_KEY (covered by custom Semgrep rule)
- Checkov missed OIDC trust policy with no sub/aud condition (any GitHub repo can assume the role)
- Checkov did not flag actions pinned to mutable tags instead of commit SHAs