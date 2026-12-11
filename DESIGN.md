# Two-Tier Application: Network & Access Design Document

**Project:** Task 03 — Networking and Access Design  
**Target Platform:** AWS (region-agnostic, illustrated with `us-east-1`)  
**Status:** Design + Attached Policy Documents + Executable Validation Suite

---

## 1. Executive Summary

This document defines the network segmentation, least-privilege IAM permission model, and secret-isolation architecture for a **two-tier web application**:

1. **Tier 1 — Web & Application Tier:** An internet-facing Application Load Balancer (ALB) placed in **public subnets** forwards HTTPS-terminated traffic to stateless application compute instances/containers running in **private application subnets**.
2. **Tier 2 — Data Tier:** A managed relational database (PostgreSQL on Amazon RDS) placed in **isolated private data subnets** with no route to the internet.

Every requirement in the brief is enforced both architecturally and in the attached policy documents:

- **Public and private subnets separated:** Explicit CIDR partitioning, separate route tables (IGW only on public subnets; NAT + PrivateLink VPC Endpoints for private app subnets; zero internet routing on private data subnets), Security Group chaining, and Network ACL guardrails.
- **Least-privilege access policy written out:** Separate IAM roles for runtime compute, CI/CD deployment, and read-only auditing—scoped to exact actions, exact resource ARNs, and strict IAM condition keys (`aws:SecureTransport`, `kms:ViaService`, `aws:SourceVpce`).
- **Secrets kept out of the application:** Database credentials and API keys live exclusively in AWS Secrets Manager (encrypted with a dedicated KMS Customer Managed Key and rotated every 30 days). The application holds zero static secrets on disk, in source code, or in build-time environment variables; it retrieves credentials dynamically at startup via its IAM Role over a VPC Interface Endpoint.

---

## 2. Network Architecture & Subnet Separation

### 2.1 Topology Overview

```mermaid
flowchart LR
    Internet((Internet Users)) -->|HTTPS :443| IGW[Internet Gateway]

    subgraph VPC["VPC (10.0.0.0/16) — Multi-AZ (AZ-a & AZ-b)"]
        IGW --> ALB

        subgraph Public["Public Subnets (10.0.1.0/24, 10.0.2.0/24)"]
            ALB["Application Load Balancer<br/>(sg-alb)"]
            NAT["NAT Gateway<br/>(Outbound OS/Patch Only)"]
        end

        subgraph PrivateApp["Private App Subnets (10.0.10.0/24, 10.0.11.0/24)"]
            App["Tier 1: App Compute<br/>(sg-app, no public IP)"]
            VPCE["VPC Interface Endpoints<br/>Secrets Manager & SSM<br/>(sg-vpce)"]
        end

        subgraph PrivateData["Private Data Subnets (10.0.20.0/24, 10.0.21.0/24)"]
            DB[("Tier 2: RDS PostgreSQL<br/>(sg-db, Multi-AZ)")]
        end

        ALB -->|HTTP :8080<br/>sg-alb -> sg-app| App
        App -->|PostgreSQL :5432<br/>sg-app -> sg-db| DB
        App -->|HTTPS :443 PrivateLink<br/>GetSecretValue| VPCE
        App -.->|Outbound Patching :443| NAT
        NAT -.-> IGW
    end
```

### 2.2 Subnet & Routing Matrix

All subnets reside inside `10.0.0.0/16` across two Availability Zones (`az-a`, `az-b`) for high availability.

| Tier / Zone | Subnet Name | CIDR Block | Route Table Targets | Public IP on Launch |
|---|---|---|---|---|
| Public (AZ-a) | `public-a` | `10.0.1.0/24` | `10.0.0.0/16 -> local`, `0.0.0.0/0 -> igw` | No (ALB manages EIPs) |
| Public (AZ-b) | `public-b` | `10.0.2.0/24` | `10.0.0.0/16 -> local`, `0.0.0.0/0 -> igw` | No (ALB manages EIPs) |
| Private App (AZ-a) | `private-app-a` | `10.0.10.0/24` | `10.0.0.0/16 -> local`, `0.0.0.0/0 -> nat-gw`, `s3 -> gw-vpce` | **No** |
| Private App (AZ-b) | `private-app-b` | `10.0.11.0/24` | `10.0.0.0/16 -> local`, `0.0.0.0/0 -> nat-gw`, `s3 -> gw-vpce` | **No** |
| Private Data (AZ-a) | `private-data-a` | `10.0.20.0/24` | `10.0.0.0/16 -> local` *(no default route)* | **No** |
| Private Data (AZ-b) | `private-data-b` | `10.0.21.0/24` | `10.0.0.0/16 -> local` *(no default route)* | **No** |

**Key Network Controls:**
- **No SSH Bastion / No Port 22:** Administrative shell access uses **AWS Systems Manager (SSM) Session Manager** via VPC Interface Endpoints (`ssm`, `ssmmessages`, `ec2messages`). Port `22` is closed across all Security Groups and NACLs.
- **Stateful Chained Security Groups:** Instead of trusting broad CIDR ranges, `sg-app` trusts only `sg-alb` as its source, and `sg-db` trusts only `sg-app` as its source.
- **Stateless NACL Guardrails:** Attached in [policies/network/nacls-and-routes.json](file:///c:/Users/User/Downloads/network/policies/network/nacls-and-routes.json) to provide defense-in-depth at subnet boundaries (blocking direct internet traffic from reaching private data subnets even if a Security Group were misconfigured).

### 2.3 Security Group Rules Summary

Defined declaratively in [policies/network/security-groups.json](file:///c:/Users/User/Downloads/network/policies/network/security-groups.json):

| Security Group | Inbound Source | Protocol / Port | Outbound Destination | Purpose |
|---|---|---|---|---|
| `sg-alb` | `0.0.0.0/0` | TCP `443` | `sg-app` on TCP `8080` | Public HTTPS ingress; forwards only to App tier |
| `sg-app` | `sg-alb` | TCP `8080` | `sg-db` (`5432`), `sg-vpce` (`443`), `0.0.0.0/0` (`443` via NAT) | App runtime traffic, DB queries, PrivateLink secrets fetch |
| `sg-db` | `sg-app` | TCP `5432` | *None* (stateful return only) | Isolated database tier; zero outbound initiation |
| `sg-vpce` | `sg-app` | TCP `443` | *None* | PrivateLink access to Secrets Manager & SSM |

---

## 3. Least-Privilege Access Model (IAM)

Permissions are split by persona so no single role holds both deployment control and production secret access.

| Role | Purpose | Allowed Scope | Explicit Guardrails | Policy File |
|---|---|---|---|---|
| `app-runtime-role` | Assumed by Tier 1 App compute via STS | Read *only* `prod/two-tier-app/db-credentials` secret; decrypt via KMS *only* through Secrets Manager; write logs to `/aws/two-tier-app/*` | `aws:SecureTransport: true`, `kms:ViaService` restricted to Secrets Manager, no `secretsmanager:ListSecrets` or `*` resource | [app-runtime-policy.json](file:///c:/Users/User/Downloads/network/policies/iam/app-runtime-policy.json) |
| `ci-deploy-role` | Assumed by GitHub Actions OIDC (no static IAM keys) | Update app launch template/ECS task definition and trigger rolling deploy | Explicitly denied `secretsmanager:GetSecretValue` and `kms:Decrypt` | [deploy-pipeline-policy.json](file:///c:/Users/User/Downloads/network/policies/iam/deploy-pipeline-policy.json) |
| `auditor-readonly-role` | Security & compliance review | Read-only `Describe*` / `Get*` on VPC, IAM policy metadata, and secret metadata | Explicitly denied `secretsmanager:GetSecretValue` and RDS data/snapshots | [auditor-readonly-policy.json](file:///c:/Users/User/Downloads/network/policies/iam/auditor-readonly-policy.json) |

Trust relationships are separated into [app-trust-policy.json](file:///c:/Users/User/Downloads/network/policies/iam/app-trust-policy.json), scoping `sts:AssumeRole` with `aws:SourceAccount` to prevent confused-deputy attacks.

---

## 4. Secrets Management ("Secrets Kept Out of the Application")

### 4.1 Design Principles

1. **Zero secrets in code, images, or repository:** No `.env` files, database passwords, or AWS access keys are stored in source control, container images, or EC2 user-data scripts.
2. **Runtime retrieval over PrivateLink:** On startup (see reference loader [app/config_loader.py](file:///c:/Users/User/Downloads/network/app/config_loader.py)), the application uses AWS SDK default credential resolution (IAM Instance Profile / Task Role temporary STS credentials) and calls `secretsmanager:GetSecretValue` over the VPC Interface Endpoint (`sg-vpce`).
3. **Envelope Encryption + Resource Policy:** The secret is encrypted with a dedicated Customer Managed Key ([kms-key-policy.json](file:///c:/Users/User/Downloads/network/policies/secrets/kms-key-policy.json)), and the secret's own resource policy ([secret-resource-policy.json](file:///c:/Users/User/Downloads/network/policies/secrets/secret-resource-policy.json)) denies any `GetSecretValue` call that does not originate from the expected VPC Endpoint (`aws:SourceVpce`) and `app-runtime-role`.
4. **Automatic Rotation:** Secrets Manager rotates the RDS PostgreSQL password every 30 days. The application caches credentials in memory and refreshes on authentication failure (`OperationalError` / `401`), avoiding container restarts.

### 4.2 Secret Flow Diagram

```mermaid
sequenceDiagram
    participant App as App Tier (Private Subnet)
    participant IMDS as IAM Role / STS (IMDSv2)
    participant VPCE as Secrets Manager VPC Endpoint
    participant KMS as AWS KMS (CMK)

    App->>IMDS: Request short-lived STS credentials
    IMDS-->>App: Temporary AccessKey / Token
    App->>VPCE: GetSecretValue(prod/two-tier-app/db-credentials) over TLS
    Note over VPCE: Checks IAM Policy + Resource Policy<br/>(Role ARN + SourceVpce + SecureTransport)
    VPCE->>KMS: Decrypt DEK (ViaService: secretsmanager)
    KMS-->>VPCE: Plaintext secret payload
    VPCE-->>App: JSON {host, port, dbname, username, password} in memory
    App->>App: Connect to RDS :5432 (never logs or writes secret to disk)
```

---

## 5. Attached Policy & Infrastructure Artifacts

- **IAM Policies:**
  - [policies/iam/app-trust-policy.json](file:///c:/Users/User/Downloads/network/policies/iam/app-trust-policy.json)
  - [policies/iam/app-runtime-policy.json](file:///c:/Users/User/Downloads/network/policies/iam/app-runtime-policy.json)
  - [policies/iam/deploy-pipeline-policy.json](file:///c:/Users/User/Downloads/network/policies/iam/deploy-pipeline-policy.json)
  - [policies/iam/auditor-readonly-policy.json](file:///c:/Users/User/Downloads/network/policies/iam/auditor-readonly-policy.json)
- **Network Policies:**
  - [policies/network/security-groups.json](file:///c:/Users/User/Downloads/network/policies/network/security-groups.json)
  - [policies/network/nacls-and-routes.json](file:///c:/Users/User/Downloads/network/policies/network/nacls-and-routes.json)
- **Secrets & Encryption Policies:**
  - [policies/secrets/kms-key-policy.json](file:///c:/Users/User/Downloads/network/policies/secrets/kms-key-policy.json)
  - [policies/secrets/secret-resource-policy.json](file:///c:/Users/User/Downloads/network/policies/secrets/secret-resource-policy.json)
- **Reference Implementation & Verification:**
  - [infra/main.tf](file:///c:/Users/User/Downloads/network/infra/main.tf) — Terraform configuration wiring the VPC, subnets, routes, Security Groups, KMS key, Secrets Manager secret, and IAM policies together.
  - [app/config_loader.py](file:///c:/Users/User/Downloads/network/app/config_loader.py) — Runtime secret loader demonstrating zero-hardcoded-secrets configuration.
  - [scripts/validate_design.py](file:///c:/Users/User/Downloads/network/scripts/validate_design.py) — Automated validation suite verifying network isolation, least-privilege policies, and secret hygiene.
