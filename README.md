# Two-Tier Application — Networking and Access Design

A compact, verifiable network segmentation, least-privilege IAM, and secret-isolation design for a two-tier web application on AWS.

## What Was Built

- **Design Document ([DESIGN.md](DESIGN.md)):** Full architecture diagram, subnet/routing matrix, chained Security Group model, IAM role separation, and runtime secret flow.
- **Attached Policy Documents (`policies/`):**
  - `policies/iam/app-trust-policy.json` — Service trust policy scoped by `aws:SourceAccount`.
  - `policies/iam/app-runtime-policy.json` — Scoped read-only secret access over TLS + KMS `ViaService` restriction + explicit deny on secret enumeration/writes.
  - `policies/iam/deploy-pipeline-policy.json` — CI/CD deploy permissions with explicit deny on reading/decrypting secrets.
  - `policies/iam/auditor-readonly-policy.json` — Read-only metadata inspection with explicit deny on secret values and DB snapshots.
  - `policies/network/security-groups.json` — Chained Security Groups (`sg-alb` → `sg-app` → `sg-db` / `sg-vpce`), zero `0.0.0.0/0` on private tiers, and no port `22`.
  - `policies/network/nacls-and-routes.json` — Public, private-app, and isolated private-data subnets, route tables, and NACL rules.
  - `policies/secrets/kms-key-policy.json` & `policies/secrets/secret-resource-policy.json` — KMS CMK policy and Secrets Manager resource policy enforcing `aws:SourceVpce` and `aws:SecureTransport`.
- **Reference Implementation & Verification:**
  - `infra/main.tf` — Terraform definition wiring the VPC, subnets, route tables, Security Groups, PrivateLink endpoint, KMS key, Secrets Manager secret, and IAM role.
  - `app/config_loader.py` — Runtime database configuration loader fetching credentials dynamically from Secrets Manager without storing secrets in code or `.env` files.
  - `scripts/validate_design.py` — Zero-dependency Python verification suite asserting subnet isolation, least-privilege policy constraints, and secret hygiene.

## Key Design Decisions

1. **Public ALB + Private App + Isolated Private Data:** Only the Application Load Balancer sits in public subnets (`10.0.1.0/24`, `10.0.2.0/24`). Application compute sits in private subnets (`10.0.10.0/24`, `10.0.11.0/24`) with no public IPs, and RDS PostgreSQL sits in isolated data subnets (`10.0.20.0/24`, `10.0.21.0/24`) with only a `local` VPC route.
2. **SSM Session Manager Instead of SSH Bastions:** Port `22` is completely closed across all Security Groups and NACLs; administrative access uses AWS Systems Manager over VPC Interface Endpoints.
3. **PrivateLink + IAM Roles Instead of Static Secrets:** Application compute uses short-lived STS credentials via its IAM role and fetches DB credentials over a Secrets Manager VPC Interface Endpoint, avoiding hardcoded credentials or build-time `.env` files.
4. **Placeholder Account ID (`111122223333`) & Endpoint ID:** Policy JSONs use standard AWS example IDs so they remain environment-independent and safe to publish in a public GitHub repository.

## How to Run

### 1. Run the Automated Design & Policy Verification Suite

Requires **Python 3.10+** (standard library only, no external dependencies):

```bash
python scripts/validate_design.py
```

This verifies:
- All subnet CIDRs are non-overlapping and strictly inside `10.0.0.0/16`.
- Private subnets have no route to an Internet Gateway (`igw`) and do not assign public IPs.
- Security Groups enforce `sg-alb -> sg-app -> sg-db` chaining with port `22` closed.
- IAM and Secrets Manager policies enforce `aws:SecureTransport`, `kms:ViaService`, `aws:SourceVpce`, and explicit denies on unauthorized secret access.
- No `.env` files or hardcoded credentials exist in the repository, and `app/config_loader.py` masks passwords in `repr()`.

### 2. Optional: Validate Terraform Syntax

If you have Terraform (`>= 1.5.0`) installed:

```bash
cd infra
terraform init -backend=false
terraform validate
```

## Submitting to a Public GitHub Repository

```bash
git init
git add .
git commit -m "Add two-tier network and least-privilege access design"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```
