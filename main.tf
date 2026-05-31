# =============================================================================
# ARES-7 | Terraform — IAM Zero Trust — GS2026.1 | FIAP
# Never Trust, Always Verify
# =============================================================================
# USO:
#   terraform init
#   terraform plan -var="aws_account_id=123456789012"
#   terraform apply -var="aws_account_id=123456789012"
# =============================================================================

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

  default_tags {
    tags = {
      project      = "ares7"
      environment  = "production"
      zero-trust   = "enabled"
      managed-by   = "terraform"
      course       = "FIAP-GS2026-1"
    }
  }
}

# ── Variáveis ──────────────────────────────────────────────────────────────────
variable "aws_account_id" {
  description = "Seu AWS Account ID (12 dígitos)"
  type        = string
}

variable "aws_region" {
  description = "Região principal da Ares-7"
  type        = string
  default     = "us-east-1"
}

variable "vpc_id" {
  description = "ID da VPC da Ares-7 (para POL-002)"
  type        = string
  default     = "vpc-ares7colonia0001"
}

variable "allowed_ip_ranges" {
  description = "CIDRs autorizados da rede física da Ares-7"
  type        = list(string)
  default     = [
    "10.7.10.0/24",  # VLAN 10 — Energy Core
    "10.7.20.0/24",  # VLAN 20 — Life Support
    "10.7.30.0/24",  # VLAN 30 — CommLink
    "10.7.40.0/24",  # VLAN 40 — Research Lab
    "10.7.50.0/24",  # VLAN 50 — Access Hub
    "10.7.60.0/24",  # VLAN 60 — Logistics Bay
    "172.16.7.0/24"  # Rede de gerência
  ]
}

# ── Módulos S3 ─────────────────────────────────────────────────────────────────
locals {
  modules = {
    "energy-core"   = { criticidade = "critica",    vlan = "10" }
    "life-support"  = { criticidade = "critica",    vlan = "20" }
    "commlink"      = { criticidade = "alta",       vlan = "30" }
    "research-lab"  = { criticidade = "media",      vlan = "40" }
    "access-hub"    = { criticidade = "critica",    vlan = "50" }
    "logistics-bay" = { criticidade = "media",      vlan = "60" }
  }

  critical_buckets = [
    "arn:aws:s3:::ares7-energy-core-data",
    "arn:aws:s3:::ares7-energy-core-data/*",
    "arn:aws:s3:::ares7-life-support-data",
    "arn:aws:s3:::ares7-life-support-data/*",
    "arn:aws:s3:::ares7-access-hub-data",
    "arn:aws:s3:::ares7-access-hub-data/*",
  ]
}

# ── Buckets S3 dos módulos ────────────────────────────────────────────────────
resource "aws_s3_bucket" "modules" {
  for_each = local.modules
  bucket   = "ares7-${each.key}-data"

  tags = {
    module       = each.key
    criticidade  = each.value.criticidade
    vlan         = each.value.vlan
  }
}

resource "aws_s3_bucket_versioning" "modules" {
  for_each = local.modules
  bucket   = aws_s3_bucket.modules[each.key].id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "modules" {
  for_each = local.modules
  bucket   = aws_s3_bucket.modules[each.key].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "modules" {
  for_each                = local.modules
  bucket                  = aws_s3_bucket.modules[each.key].id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# ── POLICY: Comandante ─────────────────────────────────────────────────────────
data "aws_iam_policy_document" "comandante" {
  statement {
    sid    = "ComandanteFullS3AllModules"
    effect = "Allow"
    actions = [
      "s3:GetObject", "s3:PutObject", "s3:DeleteObject",
      "s3:ListBucket", "s3:GetBucketAcl", "s3:PutBucketPolicy"
    ]
    resources = flatten([
      for m in keys(local.modules) : [
        "arn:aws:s3:::ares7-${m}-data",
        "arn:aws:s3:::ares7-${m}-data/*"
      ]
    ])
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
    condition {
      test     = "NumericLessThan"
      variable = "aws:MultiFactorAuthAge"
      values   = ["3600"]
    }
  }

  statement {
    sid    = "ComandanteIAMManagement"
    effect = "Allow"
    actions = [
      "iam:ListUsers", "iam:ListGroups", "iam:ListRoles",
      "iam:GetUser", "iam:GetGroup", "iam:GetRole",
      "iam:CreateGroup", "iam:AddUserToGroup",
      "iam:RemoveUserFromGroup", "iam:AttachGroupPolicy",
      "iam:DetachGroupPolicy"
    ]
    resources = ["*"]
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }

  statement {
    sid    = "ComandanteSSMAll"
    effect = "Allow"
    actions = [
      "ssm:GetParameter", "ssm:GetParameters",
      "ssm:GetParametersByPath", "ssm:PutParameter", "ssm:DeleteParameter"
    ]
    resources = ["arn:aws:ssm:*:*:parameter/ares7/*"]
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }

  # DENY explícito sem MFA
  statement {
    sid       = "DenyAllWithoutMFA"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
    condition {
      test     = "BoolIfExists"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["false"]
    }
  }
}

resource "aws_iam_policy" "comandante" {
  name        = "ARES7-Comandante-FullAccess"
  description = "Ares7: Comandante — acesso total com MFA obrigatorio"
  policy      = data.aws_iam_policy_document.comandante.json
  tags = { perfil = "Comandante", nivel = "L5" }
}

# ── POLICY: Engenheiro ─────────────────────────────────────────────────────────
data "aws_iam_policy_document" "engenheiro" {
  statement {
    sid     = "EngenheiroFullEnergyCore"
    effect  = "Allow"
    actions = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"]
    resources = [
      "arn:aws:s3:::ares7-energy-core-data",
      "arn:aws:s3:::ares7-energy-core-data/*"
    ]
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
    condition {
      test     = "NumericLessThan"
      variable = "aws:MultiFactorAuthAge"
      values   = ["3600"]
    }
  }

  statement {
    sid     = "EngenheiroFullLifeSupport"
    effect  = "Allow"
    actions = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"]
    resources = [
      "arn:aws:s3:::ares7-life-support-data",
      "arn:aws:s3:::ares7-life-support-data/*"
    ]
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
    condition {
      test     = "NumericLessThan"
      variable = "aws:MultiFactorAuthAge"
      values   = ["3600"]
    }
  }

  statement {
    sid     = "EngenheiroReadLogistics"
    effect  = "Allow"
    actions = ["s3:GetObject", "s3:ListBucket"]
    resources = [
      "arn:aws:s3:::ares7-logistics-bay-data",
      "arn:aws:s3:::ares7-logistics-bay-data/*"
    ]
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }

  statement {
    sid     = "DenyBlockedModules"
    effect  = "Deny"
    actions = ["*"]
    resources = [
      "arn:aws:s3:::ares7-commlink-data",
      "arn:aws:s3:::ares7-commlink-data/*",
      "arn:aws:s3:::ares7-research-lab-data",
      "arn:aws:s3:::ares7-research-lab-data/*",
      "arn:aws:s3:::ares7-access-hub-data",
      "arn:aws:s3:::ares7-access-hub-data/*"
    ]
  }

  statement {
    sid       = "DenyAllWithoutMFA"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
    condition {
      test     = "BoolIfExists"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["false"]
    }
  }
}

resource "aws_iam_policy" "engenheiro" {
  name        = "ARES7-Engenheiro-ModuleAccess"
  description = "Ares7: Engenheiro — Energy Core e Life Support"
  policy      = data.aws_iam_policy_document.engenheiro.json
  tags = { perfil = "Engenheiro", nivel = "L4" }
}

# ── POLICY: Cientista ──────────────────────────────────────────────────────────
data "aws_iam_policy_document" "cientista" {
  statement {
    sid    = "CientistaFullResearchLab"
    effect = "Allow"
    actions = [
      "s3:GetObject", "s3:PutObject", "s3:DeleteObject",
      "s3:ListBucket", "s3:GetObjectTagging", "s3:PutObjectTagging"
    ]
    resources = [
      "arn:aws:s3:::ares7-research-lab-data",
      "arn:aws:s3:::ares7-research-lab-data/*"
    ]
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
    condition {
      test     = "NumericLessThan"
      variable = "aws:MultiFactorAuthAge"
      values   = ["7200"]
    }
  }

  statement {
    sid     = "CientistaReadOnlyCommLink"
    effect  = "Allow"
    actions = ["s3:GetObject", "s3:ListBucket"]
    resources = [
      "arn:aws:s3:::ares7-commlink-data",
      "arn:aws:s3:::ares7-commlink-data/status/*"
    ]
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }

  statement {
    sid     = "DenyAllCriticalModules"
    effect  = "Deny"
    actions = ["*"]
    resources = local.critical_buckets
  }

  statement {
    sid       = "DenyAllWithoutMFA"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
    condition {
      test     = "BoolIfExists"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["false"]
    }
  }
}

resource "aws_iam_policy" "cientista" {
  name        = "ARES7-Cientista-ResearchAccess"
  description = "Ares7: Cientista — Research Lab total, CommLink leitura"
  policy      = data.aws_iam_policy_document.cientista.json
  tags = { perfil = "Cientista", nivel = "L3" }
}

# ── POLICY: Visitante ──────────────────────────────────────────────────────────
data "aws_iam_policy_document" "visitante" {
  statement {
    sid     = "VisitanteReadOnlyPublic"
    effect  = "Allow"
    actions = ["s3:GetObject", "s3:ListBucket"]
    resources = [
      "arn:aws:s3:::ares7-research-lab-data",
      "arn:aws:s3:::ares7-research-lab-data/public/*"
    ]
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
    condition {
      test     = "NumericLessThan"
      variable = "aws:MultiFactorAuthAge"
      values   = ["28800"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:ExistingObjectTag/visitor-access"
      values   = ["allowed"]
    }
  }

  statement {
    sid     = "DenyAllOtherModules"
    effect  = "Deny"
    actions = ["*"]
    resources = flatten([
      for m in ["energy-core", "life-support", "commlink", "access-hub", "logistics-bay"] : [
        "arn:aws:s3:::ares7-${m}-data",
        "arn:aws:s3:::ares7-${m}-data/*"
      ]
    ])
  }

  statement {
    sid     = "DenyAllWriteOperations"
    effect  = "Deny"
    actions = ["s3:PutObject", "s3:DeleteObject", "iam:*", "ec2:*"]
    resources = ["*"]
  }

  statement {
    sid       = "DenyAllWithoutMFA"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
    condition {
      test     = "BoolIfExists"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["false"]
    }
  }
}

resource "aws_iam_policy" "visitante" {
  name        = "ARES7-Visitante-ReadOnlyRestricted"
  description = "Ares7: Visitante — somente leitura Research Lab publico"
  policy      = data.aws_iam_policy_document.visitante.json
  tags = { perfil = "Visitante", nivel = "L1" }
}

# ── POLICIES CONDICIONAIS ──────────────────────────────────────────────────────

# POL-001: MFA
data "aws_iam_policy_document" "pol001_mfa" {
  statement {
    sid     = "POL001DenyCriticalWithoutMFA"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = local.critical_buckets
    condition {
      test     = "BoolIfExists"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["false"]
    }
  }
  statement {
    sid     = "POL001DenyCriticalMFAExpired"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = local.critical_buckets
    condition {
      test     = "NumericGreaterThan"
      variable = "aws:MultiFactorAuthAge"
      values   = ["3600"]
    }
  }
  statement {
    sid     = "POL001DenyIAMWithoutMFA"
    effect  = "Deny"
    actions = ["iam:CreateUser", "iam:DeleteUser", "iam:AttachUserPolicy", "iam:CreateRole"]
    resources = ["*"]
    condition {
      test     = "BoolIfExists"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["false"]
    }
  }
}

resource "aws_iam_policy" "pol001_mfa" {
  name        = "ARES7-POL001-MFA-CriticalModules"
  description = "POL-001: MFA obrigatorio para modulos criticos"
  policy      = data.aws_iam_policy_document.pol001_mfa.json
  tags = { policy-id = "POL-001", type = "conditional" }
}

# POL-002: Localização
data "aws_iam_policy_document" "pol002_location" {
  statement {
    sid     = "POL002DenyOutsideAres7Network"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = local.critical_buckets
    condition {
      test     = "NotIpAddress"
      variable = "aws:SourceIp"
      values   = var.allowed_ip_ranges
    }
    condition {
      test     = "Bool"
      variable = "aws:ViaAWSService"
      values   = ["false"]
    }
  }
  statement {
    sid        = "POL002DenyNonPrimaryRegion"
    effect     = "Deny"
    not_actions = ["iam:*", "sts:*", "cloudfront:*"]
    resources  = ["*"]
    condition {
      test     = "StringNotEquals"
      variable = "aws:RequestedRegion"
      values   = [var.aws_region]
    }
  }
  statement {
    sid     = "POL002RequireHTTPS"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      "arn:aws:s3:::ares7-*",
      "arn:aws:s3:::ares7-*/*"
    ]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_iam_policy" "pol002_location" {
  name        = "ARES7-POL002-Location-TimeBasedAccess"
  description = "POL-002: Restricao por localizacao e rede"
  policy      = data.aws_iam_policy_document.pol002_location.json
  tags = { policy-id = "POL-002", type = "conditional" }
}

# POL-003: Dispositivo Confiável
data "aws_iam_policy_document" "pol003_device" {
  statement {
    sid     = "POL003DenyCriticalDeviceNotCompliant"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = local.critical_buckets
    condition {
      test     = "StringNotEquals"
      variable = "aws:PrincipalTag/device-compliance"
      values   = ["true"]
    }
  }
  statement {
    sid     = "POL003DenyCriticalDeviceNotManaged"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = local.critical_buckets
    condition {
      test     = "StringNotEquals"
      variable = "aws:PrincipalTag/device-managed"
      values   = ["true"]
    }
  }
  statement {
    sid       = "POL003DenyDeviceInQuarantine"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/device-quarantine"
      values   = ["true"]
    }
  }
}

resource "aws_iam_policy" "pol003_device" {
  name        = "ARES7-POL003-TrustedDevice-Compliance"
  description = "POL-003: Dispositivo confiavel MDM compliance obrigatorio"
  policy      = data.aws_iam_policy_document.pol003_device.json
  tags = { policy-id = "POL-003", type = "conditional" }
}

# ── IAM Groups ────────────────────────────────────────────────────────────────
resource "aws_iam_group" "groups" {
  for_each = {
    "Ares7-Comandantes" = "Comandante — acesso total"
    "Ares7-Engenheiros" = "Engenheiro — Energy Core e Life Support"
    "Ares7-Cientistas"  = "Cientista — Research Lab"
    "Ares7-Visitantes"  = "Visitante — leitura restrita"
  }
  name = each.key
}

locals {
  group_policy_map = {
    "Ares7-Comandantes" = [
      aws_iam_policy.comandante.arn,
      aws_iam_policy.pol001_mfa.arn,
      aws_iam_policy.pol002_location.arn,
      aws_iam_policy.pol003_device.arn
    ]
    "Ares7-Engenheiros" = [
      aws_iam_policy.engenheiro.arn,
      aws_iam_policy.pol001_mfa.arn,
      aws_iam_policy.pol002_location.arn,
      aws_iam_policy.pol003_device.arn
    ]
    "Ares7-Cientistas" = [
      aws_iam_policy.cientista.arn,
      aws_iam_policy.pol001_mfa.arn,
      aws_iam_policy.pol002_location.arn,
      aws_iam_policy.pol003_device.arn
    ]
    "Ares7-Visitantes" = [
      aws_iam_policy.visitante.arn,
      aws_iam_policy.pol001_mfa.arn,
      aws_iam_policy.pol002_location.arn,
      aws_iam_policy.pol003_device.arn
    ]
  }
}

resource "aws_iam_group_policy_attachment" "attachments" {
  for_each = {
    for pair in flatten([
      for group, policies in local.group_policy_map : [
        for policy in policies : {
          key    = "${group}__${policy}"
          group  = group
          policy = policy
        }
      ]
    ]) : pair.key => pair
  }
  group      = each.value.group
  policy_arn = each.value.policy
}

# ── IAM Users de Exemplo ──────────────────────────────────────────────────────
locals {
  users = {
    "ares7-comandante-01"  = { group = "Ares7-Comandantes", perfil = "Comandante", nivel = "L5" }
    "ares7-engenheiro-e01" = { group = "Ares7-Engenheiros", perfil = "Engenheiro", nivel = "L4" }
    "ares7-engenheiro-v01" = { group = "Ares7-Engenheiros", perfil = "Engenheiro", nivel = "L4" }
    "ares7-cientista-c07"  = { group = "Ares7-Cientistas",  perfil = "Cientista",  nivel = "L3" }
    "ares7-visitante-v99"  = { group = "Ares7-Visitantes",  perfil = "Visitante",  nivel = "L1" }
  }
}

resource "aws_iam_user" "users" {
  for_each = local.users
  name     = each.key
  tags = {
    perfil             = each.value.perfil
    nivel-confianca    = each.value.nivel
    device-compliance  = "true"
    device-managed     = "true"
    device-os-patched  = "true"
    device-quarantine  = "false"
  }
}

resource "aws_iam_user_group_membership" "memberships" {
  for_each = local.users
  user     = aws_iam_user.users[each.key].name
  groups   = [each.value.group]
}

# ── CloudTrail ────────────────────────────────────────────────────────────────
resource "aws_s3_bucket" "cloudtrail" {
  bucket = "ares7-cloudtrail-logs-${var.aws_account_id}"
}

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  bucket                  = aws_s3_bucket.cloudtrail.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_cloudtrail" "ares7" {
  name                          = "ares7-security-trail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  tags = { type = "siem-audit" }
  depends_on = [aws_s3_bucket_policy.cloudtrail]
}

resource "aws_s3_bucket_policy" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.cloudtrail.arn
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.cloudtrail.arn}/AWSLogs/${var.aws_account_id}/*"
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      }
    ]
  })
}

# ── GuardDuty ──────────────────────────────────────────────────────────────────
resource "aws_guardduty_detector" "ares7" {
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  tags = { type = "siem-threat-detection" }
}

# ── Outputs ────────────────────────────────────────────────────────────────────
output "s3_buckets" {
  description = "ARNs dos buckets criados por módulo"
  value = { for k, v in aws_s3_bucket.modules : k => v.arn }
}

output "iam_groups" {
  description = "Grupos IAM criados"
  value = { for k, v in aws_iam_group.groups : k => v.arn }
}

output "iam_policies" {
  description = "ARNs das políticas criadas"
  value = {
    comandante  = aws_iam_policy.comandante.arn
    engenheiro  = aws_iam_policy.engenheiro.arn
    cientista   = aws_iam_policy.cientista.arn
    visitante   = aws_iam_policy.visitante.arn
    pol001_mfa  = aws_iam_policy.pol001_mfa.arn
    pol002_loc  = aws_iam_policy.pol002_location.arn
    pol003_dev  = aws_iam_policy.pol003_device.arn
  }
}

output "cloudtrail_arn" {
  value = aws_cloudtrail.ares7.arn
}

output "guardduty_id" {
  value = aws_guardduty_detector.ares7.id
}
