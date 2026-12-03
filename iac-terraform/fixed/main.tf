provider "aws" {
  region = "ap-northeast-2"
}

# 0) 입력 변수 — 비밀번호/허용 대역을 코드에서 분리
variable "db_password" {
  description = "RDS 마스터 비밀번호 (하드코딩 금지, TF_VAR_db_password 로 주입)"
  type        = string
  sensitive   = true
}
variable "admin_cidr" {
  description = "SSH 를 허용할 관리자 고정 IP 대역"
  type        = string
  default     = "203.0.113.10/32"
}
variable "vpc_cidr" {
  description = "내부 VPC 대역 (DB 접근/아웃바운드 범위)"
  type        = string
  default     = "10.0.0.0/16"
}

# 0-1) 암호화용 KMS 고객관리키(CMK)
resource "aws_kms_key" "main" {
  description             = "CMK for S3/RDS/EBS encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

# 1) 로그 S3 버킷 → 비공개 + 암호화 + 퍼블릭 차단
resource "aws_s3_bucket" "logs" {
  bucket = "company-web-logs-2026"
}
resource "aws_s3_bucket_acl" "logs_acl" {
  bucket = aws_s3_bucket.logs.id
  acl    = "private"
}
resource "aws_s3_bucket_server_side_encryption_configuration" "logs_enc" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.main.arn
    }
  }
}
resource "aws_s3_bucket_public_access_block" "logs_pab" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_versioning" "logs_ver" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration { status = "Enabled" }
}
# (심화) 접근 로그 — aws-s3-enable-bucket-logging(MEDIUM) 해소
resource "aws_s3_bucket_logging" "logs_logging" {
  bucket        = aws_s3_bucket.logs.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "access-logs/"
}

# 2) 보안 그룹 → 필요한 대역만 개방 (0.0.0.0/0 제거)
resource "aws_security_group" "web" {
  name        = "web-sg"
  description = "web/db security group (least privilege)"
  ingress {
    description = "SSH - 관리자 대역만"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }
  ingress {
    description = "MySQL - 내부 VPC 대역만"
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
  egress {
    description = "아웃바운드 - 내부 VPC 대역으로만"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.vpc_cidr]
  }
}

# 3) 사용자 DB → 비공개 + 암호화 + 비밀번호 변수화
resource "aws_db_instance" "users" {
  identifier          = "company-users"
  engine              = "mysql"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "admin"
  password            = var.db_password
  skip_final_snapshot = true
  publicly_accessible = false
  storage_encrypted   = true
  kms_key_id          = aws_kms_key.main.arn

  # 심화 하드닝 (MEDIUM·LOW 까지 0)
  backup_retention_period             = 7
  deletion_protection                 = true
  iam_database_authentication_enabled = true
  performance_insights_enabled        = true
  performance_insights_kms_key_id     = aws_kms_key.main.arn
}

# 4) 첨부파일용 EBS 볼륨 → 암호화
resource "aws_ebs_volume" "attachments" {
  availability_zone = "ap-northeast-2a"
  size              = 20
  encrypted         = true
  kms_key_id        = aws_kms_key.main.arn
}
