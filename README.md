# AWS Security Automated Exercise

A hands-on security exercise that builds a complete AWS security stack from scratch using automated shell scripts. Covers identity, network security, threat detection, active protection, encryption, and attack simulation — all verifiable in the AWS Console.

> Designed for AWS Certified Practitioner exam prep and practical security engineering experience.

---

## Architecture overview

![Roadmap](img/aws_security_exercise_roadmap.svg)

---

## Prerequisites

- AWS CLI configured (`aws configure`)
- Git Bash (Windows) or any bash-compatible shell
- AWS account (free tier covers steps 01–03, 07–11)
- Python 3 (used for JSON rendering in scripts)

---

## Repository structure

```
AWS-Security-Automated-Exercise/
├── config.env                        # Single source of truth — all config here
├── menu.sh                           # Interactive control panel
│
├── 01-setup-iam.sh
├── 02-setup-vpc-security.sh
├── 03-setup-cloudtrail.sh
├── 04-setup-guardduty.sh             # premium
├── 05-setup-inspector.sh             # premium
├── 06-setup-macie.sh                 # premium
├── 07-setup-waf.sh
├── 08-setup-shield.sh
├── 09-setup-kms-secrets.sh
├── 10-waf-simulation.sh
├── 11-security-audit.sh
├── 99-cleanup.sh
│
├── iam/
│   ├── least-privilege-policy.json
│   └── ec2-trust-policy.json
├── cloudtrail/
│   ├── bucket-policy.json
│   ├── cloudtrail-trust-policy.json
│   ├── cloudtrail-cw-policy.json
│   └── bucket-encryption.json
├── guardduty/
│   ├── eventbridge-trust-policy.json
│   ├── eventbridge-sns-policy.json
│   └── finding-rule.json
├── inspector/
│   └── finding-rule.json
├── macie/
│   ├── finding-rule.json
│   └── sample-sensitive-data.json    # fake PII — safe to commit
├── waf/
│   └── web-acl.json
├── kms/
│   ├── key-policy.json
│   └── secret-value.json
├── ec2/
│   ├── app/
│   │   ├── index.js                  # Node.js Express app
│   │   └── package.json
│   ├── app.service                   # systemd service definition
│   └── user-data.sh                  # EC2 bootstrap (pulls app from S3)
│
└── img/                              # Architecture SVG diagrams
```

---

## Quick start

```bash
git clone https://github.com/patriciaOrtuno28/AWS-Security-Automated-Exercise
cd AWS-Security-Automated-Exercise

chmod +x menu.sh
./menu.sh
```

Or run scripts directly in order:

```bash
./01-setup-iam.sh
./02-setup-vpc-security.sh
./03-setup-cloudtrail.sh
# skip 04-06 on free tier
./07-setup-waf.sh
./08-setup-shield.sh
./09-setup-kms-secrets.sh
./10-waf-simulation.sh
./11-security-audit.sh
```

---

## config.env

All scripts read from a single `config.env`. No hardcoded values anywhere else. Scripts that create resources automatically append their generated IDs (e.g. `VPC_ID`, `SG_ID`, `EC2_INSTANCE_ID`) so subsequent scripts can reference them without copy-pasting.

```bash
AWS_REGION="eu-west-1"
PROJECT_NAME="aws-security-exercise"
IAM_ROLE_NAME="security-exercise-ec2-role"
# ... (see config.env for full reference)
```

---

## Phase 1 — Foundation

### 01 — IAM

![IAM diagram](img/iam_relationships.svg)

Sets up the identity foundation for the entire exercise.

- **Account password policy** — 14-char minimum, complexity, 90-day expiry, no reuse of last 5
- **Least privilege IAM policy** — grants only the specific actions needed across EC2, ALB, WAF, KMS, GuardDuty, Macie, Inspector, S3, CloudTrail, Secrets Manager, IAM read-only
- **EC2 IAM role** — allows EC2 instances to call AWS APIs without stored credentials, via instance profile
- **Instance profile** — EC2-specific wrapper around the role
- **IAM group** — for human users; the least privilege policy is attached here

JSON templates: `iam/least-privilege-policy.json`, `iam/ec2-trust-policy.json`

**How instance profiles work:** The EC2 instance profile causes AWS STS to issue rotating temporary credentials accessible from inside the instance at `169.254.169.254` (IMDS). The AWS SDK picks these up automatically — no `AWS_ACCESS_KEY_ID` in environment variables, no secrets in code, nothing to leak.

---

### 02 — VPC security

![VPC diagram](img/vpc_security_architecture.svg)

Builds the network that all resources live in, with two independent firewall layers.

| Resource | Purpose |
|---|---|
| VPC `10.0.0.0/16` | Isolated network boundary |
| Public subnet `10.0.1.0/24` | Where EC2 and ALB live |
| Internet Gateway | Enables internet access |
| Route table | Routes `0.0.0.0/0` → IGW |
| Security Group | Instance-level firewall — stateful, inbound 80/443/3000, outbound 443/3000 |
| NACL | Subnet-level firewall — stateless, explicit rules including ephemeral ports |
| VPC Flow Logs | All traffic metadata → CloudWatch |

**Security Group vs NACL — exam distinction:**

| | Security Group | NACL |
|---|---|---|
| Level | Instance | Subnet |
| State | Stateful (return traffic auto-allowed) | Stateless (must allow both directions) |
| Rules | Allow only | Allow + Deny |
| Evaluation | All rules | Numeric order, first match wins |

**Why ephemeral ports matter in NACLs:** When a client connects to port 80, the server responds to a random high port on the client (e.g. 54231). Security Groups handle this automatically. NACLs don't — you must explicitly allow outbound TCP 1024–65535, or responses never reach the client.

---

### 03 — CloudTrail

![CloudTrail diagram](img/cloudtrail_architecture.svg)

Full audit trail of every API call made in the account.

- **Multi-region trail** — catches activity in all regions, not just `eu-west-1`
- **S3 bucket** — AES256 encrypted, versioning enabled, public access blocked
- **Log file validation** — each file is digitally signed; tamper-proof audit record
- **CloudWatch Logs** — real-time searchable stream, 30-day retention
- **DeleteTrail alarm** — fires if anyone tries to cover their tracks by deleting the trail

Every CloudTrail event records: who (`userIdentity`), what (`eventName`), when (`eventTime`), from where (`sourceIPAddress`), with what arguments (`requestParameters`), and what AWS returned (`responseElements`).

JSON templates: `cloudtrail/bucket-policy.json`, `cloudtrail/cloudtrail-cw-policy.json`

---

## Phase 2 — Detection (requires account upgrade)

### 04 — GuardDuty

![GuardDuty diagram](img/guardduty_architecture.svg)

Passive threat detection — no agents, no infrastructure changes. Analyses CloudTrail logs, VPC Flow Logs, and DNS logs using ML and AWS threat intelligence feeds.

Finding severity: 1–3 Low / 4–6 Medium / 7–8 High / 9+ Critical. An EventBridge rule routes Medium+ findings to SNS immediately.

Example findings: `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` (login from unusual location), `Recon:EC2/PortProbeUnprotectedPort` (port scan on EC2), `CryptoCurrency:EC2/BitcoinTool.B` (crypto mining).

> ⚠️ Requires account upgrade. Script `./04-setup-guardduty.sh` is ready.

---

### 05 — Inspector

![Inspector diagram](img/inspector_architecture.svg)

Active vulnerability scanning — finds known CVEs in EC2 OS, ECR container images, and Lambda dependencies. Requires SSM agent on EC2 (covered by the instance profile from step 01).

**GuardDuty vs Inspector:** GuardDuty detects active threats happening now (behavioural). Inspector finds known vulnerabilities in your resources (static analysis). Both are agentless and complementary.

> ⚠️ Requires account upgrade. Script `./05-setup-inspector.sh` is ready.

---

### 06 — Macie

![Macie diagram](img/macie_architecture.svg)

S3 sensitive data discovery. Uses ML classifiers and pattern matching to detect credit cards, SSNs, AWS keys, API tokens, and 100+ other data types. Findings include the exact S3 path and line number.

The exercise deploys a sample file with synthetic data (`macie/sample-sensitive-data.json`) to trigger findings without any real credentials.

**Macie vs GuardDuty:** Macie is S3-only and data-focused. GuardDuty covers threats across EC2, IAM, and network.

> ⚠️ Requires account upgrade. Script `./06-setup-macie.sh` is ready.

---

## Phase 3 — Protection

### 07 — WAF + ALB

![WAF diagram](img/waf_architecture.svg)

Active HTTP request inspection and blocking before traffic reaches the app. WAF attaches to the ALB, not directly to EC2.

| Priority | Rule | Blocks |
|---|---|---|
| 1 | CommonRuleSet | XSS, path traversal, ~700 patterns |
| 2 | SQLiRuleSet | SQL injection in all request parts |
| 3 | KnownBadInputsRuleSet | Log4Shell (CVE-2021-44228), SSRF |
| 4 | AmazonIpReputationList | Known malicious IPs (AWS threat intel) |
| 5 | RateLimitRule | Block IP after 100 req/min |

Default action is Allow. Rules are evaluated in priority order — first match wins.

JSON template: `waf/web-acl.json`

---

### 08 — Shield

![Shield diagram](img/shield_architecture.svg)

DDoS protection. Shield Standard is **free and automatic** — active on every AWS account from day one.

| | Shield Standard | Shield Advanced |
|---|---|---|
| Cost | Free | $3,000/month |
| Protection | L3/L4 (SYN floods, UDP reflection) | L3/L4 + L7 (HTTP floods) |
| DRT access | No | 24/7 DDoS Response Team |
| Cost protection | No | AWS credits DDoS-related charges |

For L7 protection without Advanced, use WAF rate limiting (step 07).

**Note:** Shield metrics are always published to `us-east-1`. The CloudWatch alarm for DDoS detection is created there, with a dedicated SNS topic in the same region.

---

### 09 — KMS + Secrets Manager

![KMS diagram](img/kms_secrets_architecture.svg)

![KMS flow diagram](img/kms_vs_secrets_manager_flow.svg)

**KMS Customer Managed Key:** AES-256-GCM symmetric key, hardware-backed (HSM). Key policy gives root full control and the EC2 role decrypt-only access. Automatic rotation every 365 days.

**Secrets Manager secret:** Stores DB credentials and API keys as JSON, encrypted with the CMK using envelope encryption. Every `GetSecretValue` call triggers a `kms:Decrypt` — logged in CloudTrail with caller identity and source IP.

**How envelope encryption works:** KMS generates a short-lived data encryption key (DEK), encrypts it with the CMK, and gives the encrypted DEK to Secrets Manager. Secrets Manager uses the DEK locally to encrypt your data. On retrieval, Secrets Manager asks KMS to decrypt the DEK, then uses it to decrypt the secret. The CMK never touches your actual data.

**Secrets Manager vs SSM Parameter Store:**

| | Secrets Manager | SSM Parameter Store |
|---|---|---|
| Cost | $0.40/secret/month | Free tier available |
| Auto-rotation | Yes (via Lambda) | No |
| Cross-account | Yes | Same account only |
| Best for | DB passwords, API keys | Config values, feature flags |

JSON templates: `kms/key-policy.json`, `kms/secret-value.json`

---

## Phase 4 — Simulation

### 10 — WAF attack simulation

![WAF simulation diagram](img/waf_simulation_full.svg)

Launches a real EC2 instance running the Node.js app and fires actual attack payloads to verify WAF blocks them.

**What the script does:**
1. Uploads `ec2/app/` to S3 (reuses CloudTrail bucket)
2. Renders `ec2/user-data.sh` with real bucket name and region
3. Launches `t3.micro` EC2 — user-data installs Node.js and pulls the app from S3 on boot
4. Registers EC2 with the ALB target group on port 3000
5. Waits for the health check to pass
6. Fires 8 attack payloads — reports BLOCKED / PASSED for each

**Results:**

| Attack | Result |
|---|---|
| SQLi OR bypass (`1' OR '1'='1`) | ✅ 403 Blocked |
| SQLi UNION SELECT | ✅ 403 Blocked |
| SQLi DROP TABLE | ✅ 403 Blocked |
| XSS script tag | ✅ 403 Blocked |
| XSS event handler | ✅ 403 Blocked |
| Path traversal (`../../../etc/passwd`) | ✅ 403 Blocked |
| Encoded path traversal | ✅ 403 Blocked |

The live app responds at `http://<ALB_DNS>/` with:
```json
{"message":"Hello from the security exercise!","version":"v1","hostname":"...","timestamp":"..."}
```

---

## Phase 5 — Audit

### 11 — Security audit report

Automated checks across all security controls with a scored report.

| Section | Checks |
|---|---|
| CloudTrail | Trail active, multi-region, log validation enabled |
| WAF | Web ACL exists, 5 rules active, associated with ALB, blocked request count |
| IAM | Password policy strength, EC2 role exists, no users without MFA, access key age |
| S3 | Public access blocked (all 4 settings), AES256 encryption, versioning |
| Security Groups | Dangerous ports 22/3389/5432/3306/27017 not open to internet |
| KMS | CMK enabled, automatic key rotation enabled |
| Secrets Manager | Secret exists, encrypted with CMK |

```
╔══════════════════════════════════════════════════════╗
║  PASS  19 checks passed                              ║
║  FAIL   0 checks failed                              ║
║  WARN   2 warnings                                   ║
║  Overall: SECURE (19/21 checks passed)               ║
╚══════════════════════════════════════════════════════╝
```

---

## Cleanup

```bash
./99-cleanup.sh
# Type 'borrar' to confirm
```

Deletes all resources in dependency order (EC2 → ALB → WAF → alarms → SNS → EventBridge → log groups → CloudTrail → Macie → Secrets → KMS → IAM → VPC), then restores `config.env` to its original clean state (all generated IDs removed) and restores JSON templates to their `{{PLACEHOLDER}}` state.

> **KMS note:** AWS enforces a minimum 7-day pending window before a key is deleted. It will show as `PendingDeletion` in the console until then.

---

## Known issues

**Git Bash path conversion (Windows):** Git Bash converts strings starting with `/` to Windows paths. Store paths in variables before passing to AWS CLI:
```bash
HEALTH_PATH="/health"
--health-check-path "${HEALTH_PATH}"   # correct
--health-check-path /health            # mangled by Git Bash
```

**em dash in IAM descriptions:** AWS IAM only accepts ASCII. Use `-` not `—`.

**Shield alarm region:** Shield metrics only publish to `us-east-1`. Create the CloudWatch alarm and SNS topic there.

**ALB requires two subnets in different AZs:** Script 07 automatically creates a second subnet in `eu-west-1b` if needed.

**`enable-key-rotation` does not accept aliases:** Pass `${KMS_KEY_ID}` (the key UUID), not `alias/name`.

---

## Cost estimate

| Steps | Services | Cost |
|---|---|---|
| 01–03, 08, 10–11 | IAM, VPC, CloudTrail, Shield, EC2 t3.micro | ~$0 (free tier) |
| 07 | WAF + ALB | ~$1–2 |
| 09 | KMS + Secrets Manager | ~$1–2 |
| 04–06 | GuardDuty, Inspector, Macie | Requires account upgrade |
| **Total** | | **~$2–4 USD** |

Run `./99-cleanup.sh` immediately after finishing to avoid ongoing charges.

---

## Exam quick-reference

| Topic | Key point |
|---|---|
| Shield Standard vs Advanced | Standard = L3/L4, free, automatic. Advanced = L7, $3k/month, DRT access |
| WAF | Attaches to ALB / CloudFront / API Gateway — not directly to EC2 |
| GuardDuty | Passive, agentless, analyses CloudTrail + VPC Flow + DNS |
| Inspector | Active CVE scanning — agentless for ECR, SSM-based for EC2 |
| Macie | S3-only sensitive data discovery |
| SG vs NACL | SG = stateful, instance-level, allow-only. NACL = stateless, subnet-level, allow+deny |
| KMS CMK vs AWS managed | CMK = you control key policy. AWS managed = AWS controls rotation |
| Secrets Manager vs SSM | Secrets Manager = rotation + cross-account, $0.40/secret. SSM = free, no rotation |
| CloudTrail | Multi-region, log file validation, ~15-min delivery to S3 |
| IAM instance profile | EC2 assumes role via IMDS at `169.254.169.254` — no stored credentials |
| Ephemeral ports in NACLs | Must allow outbound 1024–65535 for return traffic (NACLs are stateless) |
| Shield metrics region | Always `us-east-1`, regardless of resource region |

---

## License

MIT — free to use for learning and exam preparation.