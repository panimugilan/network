"""Automated verification suite for the two-tier network and access design.

Validates:
1. Policy JSON syntax and schema completeness.
2. Public/private subnet CIDR separation, routing isolation, and NACL hygiene.
3. Security Group least-privilege chaining and absence of SSH (port 22).
4. IAM least-privilege rules, condition keys, and explicit secret-read denies.
5. Secrets-out-of-code hygiene and runtime secret loader masking behavior.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config_loader import load_database_config  # noqa: E402


def load_json(relative_path: str) -> dict:
    path = ROOT / relative_path
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


class TestNetworkSeparation(unittest.TestCase):
    def setUp(self) -> None:
        self.net = load_json("policies/network/nacls-and-routes.json")
        self.sgs = load_json("policies/network/security-groups.json")

    def test_subnets_are_disjoint_and_inside_vpc(self) -> None:
        vpc_net = ipaddress.ip_network(self.net["vpc_cidr"])
        parsed_subnets = [
            (s["name"], ipaddress.ip_network(s["cidr"])) for s in self.net["subnets"]
        ]

        for name, cidr in parsed_subnets:
            self.assertTrue(
                cidr.subnet_of(vpc_net), f"Subnet {name} ({cidr}) outside VPC {vpc_net}"
            )

        for i, (name_a, net_a) in enumerate(parsed_subnets):
            for name_b, net_b in parsed_subnets[i + 1 :]:
                self.assertFalse(
                    net_a.overlaps(net_b),
                    f"Subnets {name_a} ({net_a}) and {name_b} ({net_b}) overlap",
                )

    def test_public_and_private_routing_separation(self) -> None:
        route_tables = self.net["route_tables"]
        public_targets = {r["target"] for r in route_tables["rtb-public"]}
        app_targets = {r["target"] for r in route_tables["rtb-private-app"]}
        data_targets = {r["target"] for r in route_tables["rtb-private-data"]}

        self.assertIn("igw", public_targets)
        self.assertNotIn("igw", app_targets)
        self.assertNotIn("igw", data_targets)
        self.assertEqual(data_targets, {"local"})

        for subnet in self.net["subnets"]:
            if subnet["tier"].startswith("private"):
                self.assertFalse(
                    subnet["map_public_ip_on_launch"],
                    f"Private subnet {subnet['name']} must not auto-assign public IPs",
                )
                self.assertNotEqual(subnet["route_table"], "rtb-public")

    def test_security_groups_least_privilege_chaining(self) -> None:
        by_id = {sg["id"]: sg for sg in self.sgs["security_groups"]}

        # Only the public ALB may accept 0.0.0.0/0, and only on HTTPS 443.
        for sg_id, sg in by_id.items():
            for rule in sg["ingress"]:
                self.assertNotIn(
                    22,
                    range(rule["from_port"], rule["to_port"] + 1),
                    f"SSH port 22 must not be open in {sg_id}",
                )
                if rule.get("source") == "0.0.0.0/0":
                    self.assertEqual(sg_id, "sg-alb")
                    self.assertEqual((rule["from_port"], rule["to_port"]), (443, 443))

        # App SG trusts only ALB SG on 8080; DB SG trusts only App SG on 5432.
        app_ingress = by_id["sg-app"]["ingress"]
        self.assertEqual(len(app_ingress), 1)
        self.assertEqual(app_ingress[0]["source_sg"], "sg-alb")
        self.assertEqual(app_ingress[0]["from_port"], 8080)

        db_ingress = by_id["sg-db"]["ingress"]
        self.assertEqual(len(db_ingress), 1)
        self.assertEqual(db_ingress[0]["source_sg"], "sg-app")
        self.assertEqual(db_ingress[0]["from_port"], 5432)
        self.assertEqual(by_id["sg-db"]["egress"], [])


class TestLeastPrivilegePolicies(unittest.TestCase):
    def test_app_runtime_policy_is_scoped_and_tls_enforced(self) -> None:
        policy = load_json("policies/iam/app-runtime-policy.json")
        statements = {s["Sid"]: s for s in policy["Statement"]}

        secret_stmt = statements["ReadOnlyTargetDbSecretOverTLS"]
        self.assertEqual(secret_stmt["Effect"], "Allow")
        self.assertNotEqual(secret_stmt["Resource"], "*")
        self.assertEqual(
            secret_stmt["Condition"]["Bool"]["aws:SecureTransport"], "true"
        )

        kms_stmt = statements["DecryptTargetSecretViaSecretsManagerOnly"]
        self.assertEqual(kms_stmt["Action"], ["kms:Decrypt"])
        self.assertNotEqual(kms_stmt["Resource"], "*")
        self.assertIn("kms:ViaService", kms_stmt["Condition"]["StringEquals"])

        deny_stmt = statements["DenySecretEnumerationAndWrites"]
        self.assertEqual(deny_stmt["Effect"], "Deny")
        self.assertIn("secretsmanager:ListSecrets", deny_stmt["Action"])

    def test_deploy_and_auditor_roles_cannot_read_secrets(self) -> None:
        for rel_path in (
            "policies/iam/deploy-pipeline-policy.json",
            "policies/iam/auditor-readonly-policy.json",
        ):
            policy = load_json(rel_path)
            denies = [s for s in policy["Statement"] if s["Effect"] == "Deny"]
            denied_actions = {a for s in denies for a in s["Action"]}
            self.assertIn(
                "secretsmanager:GetSecretValue",
                denied_actions,
                f"{rel_path} must explicitly deny secretsmanager:GetSecretValue",
            )

    def test_secret_resource_policy_enforces_vpce_and_tls(self) -> None:
        policy = load_json("policies/secrets/secret-resource-policy.json")
        statements = {s["Sid"]: s for s in policy["Statement"]}

        vpce_deny = statements["DenySecretReadOutsideExpectedVPCEndpointOrRole"]
        self.assertEqual(vpce_deny["Effect"], "Deny")
        self.assertIn("aws:SourceVpce", vpce_deny["Condition"]["StringNotEquals"])

        tls_deny = statements["DenySecretReadOverInsecureTransport"]
        self.assertEqual(tls_deny["Effect"], "Deny")
        self.assertEqual(
            tls_deny["Condition"]["Bool"]["aws:SecureTransport"], "false"
        )


class TestSecretsOutOfApplication(unittest.TestCase):
    def test_no_env_files_or_hardcoded_credentials_in_repo(self) -> None:
        secret_patterns = [
            re.compile(r"AKIA[0-9A-Z]{16}"),
            re.compile(r"-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----"),
            re.compile(r"(?i)db_password\s*=\s*['\"][^'\"]+['\"]"),
        ]
        for path in ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts:
                continue
            self.assertFalse(
                path.name.startswith(".env"),
                f"Committed env file found: {path.relative_to(ROOT)}",
            )
            if path.resolve() == Path(__file__).resolve():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pattern in secret_patterns:
                self.assertIsNone(
                    pattern.search(text),
                    f"Potential hardcoded secret matched in {path.relative_to(ROOT)}",
                )

    def test_runtime_loader_fetches_dynamically_and_masks_repr(self) -> None:
        captured: list[tuple[str, str]] = []

        def fake_fetcher(secret_id: str, region: str) -> str:
            captured.append((secret_id, region))
            return json.dumps(
                {
                    "host": "db.internal.example",
                    "port": 5432,
                    "dbname": "appdb",
                    "username": "app_user",
                    "password": "ephemeral-rotated-value",
                }
            )

        cfg = load_database_config(
            secret_id="prod/two-tier-app/db-credentials",
            region="us-east-1",
            fetcher=fake_fetcher,
        )
        self.assertEqual(captured, [("prod/two-tier-app/db-credentials", "us-east-1")])
        self.assertEqual(cfg.host, "db.internal.example")
        self.assertEqual(cfg.port, 5432)
        self.assertNotIn("ephemeral-rotated-value", repr(cfg))
        self.assertIn("password='***'", repr(cfg))


if __name__ == "__main__":
    unittest.main(verbosity=2)
