terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

# ── VPC principal del proyecto ──
resource "aws_vpc" "zt_vpc" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name    = "zero-trust-hce-vpc"
    Project = "zero-trust-hce"
  }
}

# ── Subred pública (Keycloak, FastAPI, React) ──
resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.zt_vpc.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = "us-east-1a"
  map_public_ip_on_launch = true

  tags = {
    Name    = "zt-subnet-public"
    Project = "zero-trust-hce"
  }
}

# ── Subred privada (PostgreSQL, Vault) ──
resource "aws_subnet" "private" {
  vpc_id            = aws_vpc.zt_vpc.id
  cidr_block        = "10.0.2.0/24"
  availability_zone = "us-east-1a"

  tags = {
    Name    = "zt-subnet-private"
    Project = "zero-trust-hce"
  }
}

# ── Internet Gateway ──
resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.zt_vpc.id

  tags = {
    Name    = "zt-igw"
    Project = "zero-trust-hce"
  }
}

# ── Tabla de rutas pública ──
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.zt_vpc.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }

  tags = {
    Name    = "zt-rt-public"
    Project = "zero-trust-hce"
  }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# ── Security Group: servicios públicos ──
resource "aws_security_group" "public_sg" {
  name        = "zt-public-sg"
  description = "Acceso a Keycloak, FastAPI y React"
  vpc_id      = aws_vpc.zt_vpc.id

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "HTTP"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "Keycloak"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "FastAPI"
    from_port   = 8000
    to_port     = 8000
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name    = "zt-public-sg"
    Project = "zero-trust-hce"
  }
}

# ── Security Group: base de datos (solo acceso interno) ──
resource "aws_security_group" "private_sg" {
  name        = "zt-private-sg"
  description = "Acceso solo desde la subred publica"
  vpc_id      = aws_vpc.zt_vpc.id

  ingress {
    description = "PostgreSQL desde subred publica"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.1.0/24"]
  }

  ingress {
    description = "Vault desde subred publica"
    from_port   = 8200
    to_port     = 8200
    protocol    = "tcp"
    cidr_blocks = ["10.0.1.0/24"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name    = "zt-private-sg"
    Project = "zero-trust-hce"
  }
}

# ── S3 bucket para backups cifrados de HCE ──
resource "aws_s3_bucket" "hce_backups" {
  bucket        = "zero-trust-hce-backups-${random_id.suffix.hex}"
  force_destroy = true

  tags = {
    Name    = "zt-hce-backups"
    Project = "zero-trust-hce"
  }
}

resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_s3_bucket_server_side_encryption_configuration" "hce_enc" {
  bucket = aws_s3_bucket.hce_backups.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "hce_block" {
  bucket                  = aws_s3_bucket.hce_backups.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ── Outputs útiles ──
output "vpc_id" {
  value = aws_vpc.zt_vpc.id
}

output "public_subnet_id" {
  value = aws_subnet.public.id
}

output "private_subnet_id" {
  value = aws_subnet.private.id
}

output "public_sg_id" {
  value = aws_security_group.public_sg.id
}

output "s3_bucket_name" {
  value = aws_s3_bucket.hce_backups.bucket
}
