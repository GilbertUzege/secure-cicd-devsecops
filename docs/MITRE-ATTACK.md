# MITRE ATT&CK Attack-Path Mapping

This document maps each planted flaw in the baseline DevNotes project to the [MITRE ATT&CK](https://attack.mitre.org/) technique an attacker would use against it, and to the control that now blocks it. Technique IDs refer to the ATT&CK Enterprise matrix.

## Flaw → technique → control

| Planted flaw | ATT&CK technique | Control that now blocks it |
|---|---|---|
| API token in `config.py`, the Dockerfile `ENV` and Git history | **T1552.001** Unsecured Credentials: Credentials In Files | Gitleaks on full history plus a custom Semgrep rule; secrets from the environment only; rotation |
| SQL injection, template injection and the debug console on a public API | **T1190** Exploit Public-Facing Application | Semgrep gate (registry plus custom rules); regression tests; debug off |
| `/ping` command injection | **T1059.004** Command and Scripting Interpreter: Unix Shell | Endpoint removed; `shell=True` rule; `test_ping_endpoint_removed` |
| Unsafe YAML deserialisation (confirmed code execution) | **T1059.006** Command and Scripting Interpreter: Python | `yaml.safe_load` plus validation; Semgrep rule; regression test |
| Vulnerable and unused libraries | **T1195.001** Supply Chain Compromise: Compromise Software Dependencies and Development Tools | Trivy fs gate; unused libraries removed; Dependabot |
| Actions referenced by mutable tags | **T1195.002** Supply Chain Compromise: Compromise Software Supply Chain | Full-SHA pinning enforced by repository setting; checksum-verified tool downloads |
| `permissions: write-all` on every job | **T1528** Steal Application Access Token | `permissions: {}` plus per-job scopes; `persist-credentials: false` |
| Container runs as root, with an unpatched setuid LPE in shadow-utils | **T1611** Escape to Host; **T1068** Exploitation for Privilege Escalation | Non-root `USER 10001`; `apt-get upgrade`; slim base; smoke test asserts the UID |
| OIDC trust policy with no `sub`/`aud` condition | **T1078.004** Valid Accounts: Cloud Accounts | Trust limited to this repo's `production` environment; custom Semgrep OIDC rule |
| Deploy role with `Action "*"` on `Resource "*"` | **T1098.001** Account Manipulation: Additional Cloud Credentials | Three least-privilege statements (one bucket prefix, one KMS key) |
| Public-read S3 bucket | **T1530** Data from Cloud Storage | Public access block, ACLs disabled, TLS-only policy, KMS encryption |
| SSH open to 0.0.0.0/0 | **T1133** External Remote Services | No SSH ingress; SSM Session Manager |
| Unrestricted egress | **T1041** Exfiltration Over C2 Channel | Egress limited to TCP 443 |
| Unsigned images deployed by mutable tag | **T1525** Implant Internal Image | Cosign keyless signing; signature re-verified by digest before every deploy and rollback |

## Attack paths

Each path chains the flaws together the way an attacker would. The **bold** control is the earliest point where the chain now breaks.

### Path A: public repository to everyone's data
1. The attacker reads the public repo and finds the API token (**T1552.001**).
2. They use it to write notes, and SQL injection (**T1190**) returns every user's private notes.

**Now broken at step 1:** the token is gone from the code and image, and the committed value was **rotated** (the old token returns 401). The SQL injection is also fixed and covered by a test.

### Path B: internet to a root shell to exfiltration
1. `/ping?host=127.0.0.1;…` injects a shell command (**T1190 → T1059.004**).
2. The command runs as **root** in the container, with an unpatched privilege-escalation bug available (**T1611 / T1068**).
3. Unrestricted egress lets data and a reverse shell out (**T1041**).

**Now broken at step 1:** the endpoint no longer exists. Even before the code fix, the hardened image ran the same injection as `uid=10001(app)`, and egress is limited to 443. Three independent layers.

### Path C: the attacker's own GitHub repository to the AWS account
1. The attacker creates *any* GitHub repo and requests an OIDC token from GitHub Actions.
2. The trust policy has no `sub` condition, so AWS issues credentials for the deploy role (**T1078.004**).
3. With `Action "*"`, they create persistent credentials (**T1098.001**) and read the bucket (**T1530**).

**Now broken at step 2:** the trust accepts only `repo:GilbertUzege/secure-cicd-devsecops:environment:production`, and that environment requires manual approval. Even a matching token gets only one bucket prefix and one key. No scanner flagged this flaw; a custom Semgrep rule now enforces it on every push.

### Path D: a hijacked action to a poisoned production image
1. An attacker force-pushes a malicious commit to a tag of a third-party action, as happened to trivy-action in March 2026 (**T1195.002**).
2. The action runs inside a job whose token has `write-all`, and steals it (**T1528**).
3. They push a backdoored image under the tag production uses (**T1525**).

**Now broken at step 1:** every action is pinned to a full commit SHA, and the repository refuses tag references. Even if a tool were compromised, scan jobs hold only `contents: read` and `security-events: write`. And an image not signed by this repo's `main` workflow fails verification at deploy and rollback, even with human approval.

## Takeaway

No single control stops every path. Paths A–D are each broken by **two or more independent controls**, and the most dangerous one (Path C) was invisible to every scanner I used. That's why the pipeline combines automated gates with custom rules, tests, signing and human approval.
