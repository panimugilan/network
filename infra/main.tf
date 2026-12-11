terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "vpc_cidr" {
  type    = string
  default = "10.0.0.0/16"
}

# ---------------------------------------------------------------------------
# VPC & Subnets (Public vs. Private App vs. Isolated Private Data)
# ---------------------------------------------------------------------------
resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "two-tier-vpc" }
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "two-tier-igw" }
}

resource "aws_subnet" "public" {
  for_each = {
    a = { cidr = "10.0.1.0/24", az = "${var.aws_region}a" }
    b = { cidr = "10.0.2.0/24", az = "${var.aws_region}b" }
  }

  vpc_id                  = aws_vpc.main.id
  cidr_block              = each.value.cidr
  availability_zone       = each.value.az
  map_public_ip_on_launch = false

  tags = { Name = "public-${each.key}", Tier = "public" }
}

resource "aws_subnet" "private_app" {
  for_each = {
    a = { cidr = "10.0.10.0/24", az = "${var.aws_region}a" }
    b = { cidr = "10.0.11.0/24", az = "${var.aws_region}b" }
  }

  vpc_id                  = aws_vpc.main.id
  cidr_block              = each.value.cidr
  availability_zone       = each.value.az
  map_public_ip_on_launch = false

  tags = { Name = "private-app-${each.key}", Tier = "private-app" }
}

resource "aws_subnet" "private_data" {
  for_each = {
    a = { cidr = "10.0.20.0/24", az = "${var.aws_region}a" }
    b = { cidr = "10.0.21.0/24", az = "${var.aws_region}b" }
  }

  vpc_id                  = aws_vpc.main.id
  cidr_block              = each.value.cidr
  availability_zone       = each.value.az
  map_public_ip_on_launch = false

  tags = { Name = "private-data-${each.key}", Tier = "private-data" }
}

# ---------------------------------------------------------------------------
# Route Tables & NAT Gateway
# ---------------------------------------------------------------------------
resource "aws_eip" "nat" {
  domain = "vpc"
  tags   = { Name = "two-tier-nat-eip" }
}

resource "aws_nat_gateway" "nat" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public["a"].id
  depends_on    = [aws_internet_gateway.igw]
  tags          = { Name = "two-tier-nat" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
  tags = { Name = "rtb-public" }
}

resource "aws_route_table" "private_app" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.nat.id
  }
  tags = { Name = "rtb-private-app" }
}

# Isolated data route table: local VPC traffic only, no IGW or NAT.
resource "aws_route_table" "private_data" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "rtb-private-data" }
}

resource "aws_route_table_association" "public" {
  for_each       = aws_subnet.public
  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table_association" "private_app" {
  for_each       = aws_subnet.private_app
  subnet_id      = each.value.id
  route_table_id = aws_route_table.private_app.id
}

resource "aws_route_table_association" "private_data" {
  for_each       = aws_subnet.private_data
  subnet_id      = each.value.id
  route_table_id = aws_route_table.private_data.id
}

# ---------------------------------------------------------------------------
# Chained Security Groups (Zero 0.0.0.0/0 on Private Tiers, Zero Port 22)
# ---------------------------------------------------------------------------
resource "aws_security_group" "alb" {
  name        = "two-tier-alb-sg"
  description = "Public ALB HTTPS ingress"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "app" {
  name        = "two-tier-app-sg"
  description = "Private App tier ingress from ALB SG only"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }
}

resource "aws_security_group" "db" {
  name        = "two-tier-db-sg"
  description = "Private DB tier ingress from App SG only"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]
  }
}

resource "aws_security_group" "vpce" {
  name        = "two-tier-vpce-sg"
  description = "PrivateLink endpoints reachable from App SG only"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]
  }
}

resource "aws_vpc_security_group_egress_rule" "alb_to_app" {
  security_group_id            = aws_security_group.alb.id
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
}

resource "aws_vpc_security_group_egress_rule" "app_to_db" {
  security_group_id            = aws_security_group.app.id
  referenced_security_group_id = aws_security_group.db.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_vpc_security_group_egress_rule" "app_to_vpce" {
  security_group_id            = aws_security_group.app.id
  referenced_security_group_id = aws_security_group.vpce.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

# ---------------------------------------------------------------------------
# PrivateLink Endpoint for Secrets Manager
# ---------------------------------------------------------------------------
resource "aws_vpc_endpoint" "secretsmanager" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.secretsmanager"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [for s in aws_subnet.private_app : s.id]
  security_group_ids  = [aws_security_group.vpce.id]
  private_dns_enabled = true
}

# ---------------------------------------------------------------------------
# Least-Privilege IAM & KMS-Encrypted Secrets Manager Secret
# ---------------------------------------------------------------------------
resource "aws_iam_role" "app_runtime" {
  name               = "app-runtime-role"
  assume_role_policy = file("${path.module}/../policies/iam/app-trust-policy.json")
}

resource "aws_iam_role_policy" "app_runtime" {
  name   = "app-runtime-least-privilege"
  role   = aws_iam_role.app_runtime.id
  policy = file("${path.module}/../policies/iam/app-runtime-policy.json")
}

resource "aws_kms_key" "secrets" {
  description         = "CMK for two-tier app database secret"
  enable_key_rotation = true
  policy              = file("${path.module}/../policies/secrets/kms-key-policy.json")
}

resource "aws_secretsmanager_secret" "db_credentials" {
  name       = "prod/two-tier-app/db-credentials"
  kms_key_id = aws_kms_key.secrets.arn
}
