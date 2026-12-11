"""Runtime configuration loader for the two-tier application.

Demonstrates keeping secrets completely out of application code, images, and
configuration files by fetching database credentials dynamically at runtime
from AWS Secrets Manager via the attached IAM role over PrivateLink.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class DatabaseConfig:
    """In-memory database connection settings (never persisted to disk)."""

    host: str
    port: int
    dbname: str
    username: str
    password: str

    def __repr__(self) -> str:
        """Mask password so credentials are never accidentally logged."""
        return (
            f"DatabaseConfig(host={self.host!r}, port={self.port}, "
            f"dbname={self.dbname!r}, username={self.username!r}, password='***')"
        )


def _fetch_from_aws_secrets_manager(secret_id: str, region: str) -> str:
    """Fetch a secret payload using the instance/task IAM role (no static keys)."""
    import boto3  # Imported lazily so unit tests run without boto3 installed.

    client = boto3.client("secretsmanager", region_name=region)
    response = client.get_secret_value(SecretId=secret_id)
    return response["SecretString"]


def load_database_config(
    secret_id: str | None = None,
    region: str | None = None,
    fetcher: Callable[[str, str], str] | None = None,
) -> DatabaseConfig:
    """Load DB credentials dynamically at runtime using a secret identifier only.

    Args:
        secret_id: Name or ARN of the secret in AWS Secrets Manager. Defaults to
            the `DB_SECRET_ID` environment variable (non-sensitive identifier).
        region: AWS region name. Defaults to `AWS_REGION` or `us-east-1`.
        fetcher: Optional injectable fetcher for local testing.
    """
    resolved_secret_id = secret_id or os.environ.get(
        "DB_SECRET_ID", "prod/two-tier-app/db-credentials"
    )
    resolved_region = region or os.environ.get("AWS_REGION", "us-east-1")
    resolve = fetcher or _fetch_from_aws_secrets_manager

    raw_payload = resolve(resolved_secret_id, resolved_region)
    data = json.loads(raw_payload)

    required_keys = ("host", "port", "dbname", "username", "password")
    missing = [key for key in required_keys if key not in data]
    if missing:
        raise ValueError(f"Secret payload missing required fields: {missing}")

    return DatabaseConfig(
        host=str(data["host"]),
        port=int(data["port"]),
        dbname=str(data["dbname"]),
        username=str(data["username"]),
        password=str(data["password"]),
    )
