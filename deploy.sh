#!/usr/bin/env bash
# =============================================================================
# ARES-7 | Script de Deploy AWS IAM — GS2026.1 | FIAP Engenharia da Computação
# Arquitetura Zero Trust — Never Trust, Always Verify
# =============================================================================
# COMO USAR:
#   1. Configure suas credenciais AWS: aws configure
#   2. Defina seu Account ID: export AWS_ACCOUNT_ID="123456789012"
#   3. Dê permissão de execução: chmod +x deploy.sh
#   4. Execute: ./deploy.sh
# =============================================================================

set -euo pipefail

# ── Cores para output legível ─────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

log_info()    { echo -e "${BLUE}[INFO]${NC}  $1"; }
log_ok()      { echo -e "${GREEN}[OK]${NC}    $1"; }
log_warn()    { echo -e "${YELLOW}[WARN]${NC}  $1"; }
log_error()   { echo -e "${RED}[ERROR]${NC} $1"; }
log_section() { echo -e "\n${BOLD}${CYAN}══════════════════════════════════════════${NC}"; \
                echo -e "${BOLD}${CYAN}  $1${NC}"; \
                echo -e "${BOLD}${CYAN}══════════════════════════════════════════${NC}"; }

# ── Validações iniciais ────────────────────────────────────────────────────────
if [[ -z "${AWS_ACCOUNT_ID:-}" ]]; then
  log_error "Defina: export AWS_ACCOUNT_ID='seu-account-id'"
  exit 1
fi

REGION="${AWS_REGION:-us-east-1}"
PREFIX="ares7"
TIMESTAMP=$(date +%Y%m%d-%H%M%S)

log_section "ARES-7 IAM Deploy — $TIMESTAMP"
log_info "Account ID : $AWS_ACCOUNT_ID"
log_info "Região     : $REGION"
log_info "Prefixo    : $PREFIX"
echo ""

# =============================================================================
# PASSO 1: Criar Buckets S3 dos Módulos (com criptografia e versionamento)
# =============================================================================
log_section "PASSO 1/6 — Criando Buckets S3 dos Módulos"

declare -A BUCKETS=(
  ["energy-core"]="Energy Core — VLAN 10 — CRÍTICO"
  ["life-support"]="Life Support — VLAN 20 — CRÍTICO"
  ["commlink"]="CommLink — VLAN 30 — ALTO"
  ["research-lab"]="Research Lab — VLAN 40 — MÉDIO"
  ["access-hub"]="Access Hub — VLAN 50 — CRÍTICO"
  ["logistics-bay"]="Logistics Bay — VLAN 60 — MÉDIO"
)

for MODULE in "${!BUCKETS[@]}"; do
  BUCKET_NAME="${PREFIX}-${MODULE}-data"
  DESCRIPTION="${BUCKETS[$MODULE]}"

  log_info "Criando bucket: $BUCKET_NAME ($DESCRIPTION)"

  # Criar bucket
  if [[ "$REGION" == "us-east-1" ]]; then
    aws s3api create-bucket \
      --bucket "$BUCKET_NAME" \
      --region "$REGION" 2>/dev/null || log_warn "Bucket $BUCKET_NAME já existe"
  else
    aws s3api create-bucket \
      --bucket "$BUCKET_NAME" \
      --region "$REGION" \
      --create-bucket-configuration LocationConstraint="$REGION" 2>/dev/null \
      || log_warn "Bucket $BUCKET_NAME já existe"
  fi

  # Habilitar versionamento
  aws s3api put-bucket-versioning \
    --bucket "$BUCKET_NAME" \
    --versioning-configuration Status=Enabled

  # Habilitar criptografia AES-256
  aws s3api put-bucket-encryption \
    --bucket "$BUCKET_NAME" \
    --server-side-encryption-configuration '{
      "Rules": [{
        "ApplyServerSideEncryptionByDefault": {
          "SSEAlgorithm": "AES256"
        },
        "BucketKeyEnabled": true
      }]
    }'

  # Bloquear acesso público
  aws s3api put-public-access-block \
    --bucket "$BUCKET_NAME" \
    --public-access-block-configuration \
      "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

  # Taguear o bucket
  aws s3api put-bucket-tagging \
    --bucket "$BUCKET_NAME" \
    --tagging "TagSet=[
      {Key=project,Value=ares7},
      {Key=module,Value=$MODULE},
      {Key=environment,Value=production},
      {Key=criticidade,Value=critica},
      {Key=zero-trust,Value=enabled}
    ]"

  log_ok "Bucket $BUCKET_NAME configurado ✓"
done

# =============================================================================
# PASSO 2: Criar Políticas IAM (RBAC)
# =============================================================================
log_section "PASSO 2/6 — Criando Políticas IAM RBAC"

# ── Função auxiliar para criar política ──────────────────────────────────────
create_policy() {
  local POLICY_NAME="$1"
  local POLICY_DOCUMENT="$2"
  local DESCRIPTION="$3"

  log_info "Criando política: $POLICY_NAME"

  # Verificar se já existe
  if aws iam get-policy \
      --policy-arn "arn:aws:iam::${AWS_ACCOUNT_ID}:policy/${POLICY_NAME}" \
      >/dev/null 2>&1; then
    log_warn "Política $POLICY_NAME já existe — criando nova versão"
    aws iam create-policy-version \
      --policy-arn "arn:aws:iam::${AWS_ACCOUNT_ID}:policy/${POLICY_NAME}" \
      --policy-document "$POLICY_DOCUMENT" \
      --set-as-default >/dev/null
  else
    aws iam create-policy \
      --policy-name "$POLICY_NAME" \
      --policy-document "$POLICY_DOCUMENT" \
      --description "$DESCRIPTION" \
      --tags \
        "Key=project,Value=ares7" \
        "Key=type,Value=rbac" \
        "Key=zero-trust,Value=enabled" \
      >/dev/null
  fi

  log_ok "Política $POLICY_NAME criada ✓"
}

# ── RBAC: Comandante ──────────────────────────────────────────────────────────
POLICY_COMANDANTE=$(cat << 'POLICY_EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ComandanteFullS3AllModules",
      "Effect": "Allow",
      "Action": ["s3:GetObject","s3:PutObject","s3:DeleteObject","s3:ListBucket","s3:GetBucketAcl","s3:PutBucketPolicy"],
      "Resource": [
        "arn:aws:s3:::ares7-energy-core-data","arn:aws:s3:::ares7-energy-core-data/*",
        "arn:aws:s3:::ares7-life-support-data","arn:aws:s3:::ares7-life-support-data/*",
        "arn:aws:s3:::ares7-commlink-data","arn:aws:s3:::ares7-commlink-data/*",
        "arn:aws:s3:::ares7-research-lab-data","arn:aws:s3:::ares7-research-lab-data/*",
        "arn:aws:s3:::ares7-access-hub-data","arn:aws:s3:::ares7-access-hub-data/*",
        "arn:aws:s3:::ares7-logistics-bay-data","arn:aws:s3:::ares7-logistics-bay-data/*"
      ],
      "Condition": {
        "Bool": {"aws:MultiFactorAuthPresent": "true"},
        "NumericLessThan": {"aws:MultiFactorAuthAge": "3600"}
      }
    },
    {
      "Sid": "ComandanteIAMManagement",
      "Effect": "Allow",
      "Action": ["iam:ListUsers","iam:ListGroups","iam:ListRoles","iam:GetUser","iam:GetGroup","iam:GetRole","iam:CreateGroup","iam:AddUserToGroup","iam:RemoveUserFromGroup","iam:AttachGroupPolicy","iam:DetachGroupPolicy"],
      "Resource": "*",
      "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    },
    {
      "Sid": "ComandanteSSMAll",
      "Effect": "Allow",
      "Action": ["ssm:GetParameter","ssm:GetParameters","ssm:GetParametersByPath","ssm:PutParameter","ssm:DeleteParameter"],
      "Resource": "arn:aws:ssm:*:*:parameter/ares7/*",
      "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    },
    {
      "Sid": "DenyAllWithoutMFA",
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
    }
  ]
}
POLICY_EOF
)

create_policy "ARES7-Comandante-FullAccess" "$POLICY_COMANDANTE" \
  "Ares7: Comandante — acesso total a todos os modulos com MFA obrigatorio"

# ── RBAC: Engenheiro ──────────────────────────────────────────────────────────
POLICY_ENGENHEIRO=$(cat << 'POLICY_EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EngenheiroFullEnergyCore",
      "Effect": "Allow",
      "Action": ["s3:GetObject","s3:PutObject","s3:DeleteObject","s3:ListBucket"],
      "Resource": ["arn:aws:s3:::ares7-energy-core-data","arn:aws:s3:::ares7-energy-core-data/*"],
      "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"},"NumericLessThan": {"aws:MultiFactorAuthAge": "3600"}}
    },
    {
      "Sid": "EngenheiroFullLifeSupport",
      "Effect": "Allow",
      "Action": ["s3:GetObject","s3:PutObject","s3:DeleteObject","s3:ListBucket"],
      "Resource": ["arn:aws:s3:::ares7-life-support-data","arn:aws:s3:::ares7-life-support-data/*"],
      "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"},"NumericLessThan": {"aws:MultiFactorAuthAge": "3600"}}
    },
    {
      "Sid": "EngenheiroReadOnlyLogistics",
      "Effect": "Allow",
      "Action": ["s3:GetObject","s3:ListBucket"],
      "Resource": ["arn:aws:s3:::ares7-logistics-bay-data","arn:aws:s3:::ares7-logistics-bay-data/*"],
      "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    },
    {
      "Sid": "DenyBlockedModules",
      "Effect": "Deny",
      "Action": "*",
      "Resource": [
        "arn:aws:s3:::ares7-commlink-data","arn:aws:s3:::ares7-commlink-data/*",
        "arn:aws:s3:::ares7-research-lab-data","arn:aws:s3:::ares7-research-lab-data/*",
        "arn:aws:s3:::ares7-access-hub-data","arn:aws:s3:::ares7-access-hub-data/*"
      ]
    },
    {
      "Sid": "DenyAllWithoutMFA",
      "Effect": "Deny","Action": "*","Resource": "*",
      "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
    }
  ]
}
POLICY_EOF
)

create_policy "ARES7-Engenheiro-ModuleAccess" "$POLICY_ENGENHEIRO" \
  "Ares7: Engenheiro — Energy Core e Life Support com MFA obrigatorio"

# ── RBAC: Cientista ───────────────────────────────────────────────────────────
POLICY_CIENTISTA=$(cat << 'POLICY_EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CientistaFullResearchLab",
      "Effect": "Allow",
      "Action": ["s3:GetObject","s3:PutObject","s3:DeleteObject","s3:ListBucket","s3:GetObjectTagging","s3:PutObjectTagging"],
      "Resource": ["arn:aws:s3:::ares7-research-lab-data","arn:aws:s3:::ares7-research-lab-data/*"],
      "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"},"NumericLessThan": {"aws:MultiFactorAuthAge": "7200"}}
    },
    {
      "Sid": "CientistaReadOnlyCommLink",
      "Effect": "Allow",
      "Action": ["s3:GetObject","s3:ListBucket"],
      "Resource": ["arn:aws:s3:::ares7-commlink-data","arn:aws:s3:::ares7-commlink-data/status/*"],
      "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    },
    {
      "Sid": "CientistaReadOnlyLogistics",
      "Effect": "Allow",
      "Action": ["s3:GetObject","s3:ListBucket"],
      "Resource": ["arn:aws:s3:::ares7-logistics-bay-data","arn:aws:s3:::ares7-logistics-bay-data/lab-supplies/*"],
      "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    },
    {
      "Sid": "DenyAllCriticalModules",
      "Effect": "Deny","Action": "*",
      "Resource": [
        "arn:aws:s3:::ares7-energy-core-data","arn:aws:s3:::ares7-energy-core-data/*",
        "arn:aws:s3:::ares7-life-support-data","arn:aws:s3:::ares7-life-support-data/*",
        "arn:aws:s3:::ares7-access-hub-data","arn:aws:s3:::ares7-access-hub-data/*"
      ]
    },
    {
      "Sid": "DenyAllWithoutMFA",
      "Effect": "Deny","Action": "*","Resource": "*",
      "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
    }
  ]
}
POLICY_EOF
)

create_policy "ARES7-Cientista-ResearchAccess" "$POLICY_CIENTISTA" \
  "Ares7: Cientista — Research Lab acesso total, CommLink e Logistics leitura"

# ── RBAC: Visitante ───────────────────────────────────────────────────────────
POLICY_VISITANTE=$(cat << 'POLICY_EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "VisitanteReadOnlyPublicResearch",
      "Effect": "Allow",
      "Action": ["s3:GetObject","s3:ListBucket"],
      "Resource": ["arn:aws:s3:::ares7-research-lab-data","arn:aws:s3:::ares7-research-lab-data/public/*"],
      "Condition": {
        "Bool": {"aws:MultiFactorAuthPresent": "true"},
        "NumericLessThan": {"aws:MultiFactorAuthAge": "28800"},
        "StringEquals": {"s3:ExistingObjectTag/visitor-access": "allowed"}
      }
    },
    {
      "Sid": "DenyAllOtherModules",
      "Effect": "Deny","Action": "*",
      "Resource": [
        "arn:aws:s3:::ares7-energy-core-data","arn:aws:s3:::ares7-energy-core-data/*",
        "arn:aws:s3:::ares7-life-support-data","arn:aws:s3:::ares7-life-support-data/*",
        "arn:aws:s3:::ares7-commlink-data","arn:aws:s3:::ares7-commlink-data/*",
        "arn:aws:s3:::ares7-access-hub-data","arn:aws:s3:::ares7-access-hub-data/*",
        "arn:aws:s3:::ares7-logistics-bay-data","arn:aws:s3:::ares7-logistics-bay-data/*"
      ]
    },
    {
      "Sid": "DenyAllWriteOperations",
      "Effect": "Deny",
      "Action": ["s3:PutObject","s3:DeleteObject","iam:*","ec2:*","ssm:PutParameter","ssm:DeleteParameter"],
      "Resource": "*"
    },
    {
      "Sid": "DenyAllWithoutMFA",
      "Effect": "Deny","Action": "*","Resource": "*",
      "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
    }
  ]
}
POLICY_EOF
)

create_policy "ARES7-Visitante-ReadOnlyRestricted" "$POLICY_VISITANTE" \
  "Ares7: Visitante — somente leitura Research Lab publico, sessao max 8h"

# ── Políticas Condicionais ────────────────────────────────────────────────────
POLICY_POL001=$(cat << 'POLICY_EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "POL001DenyAllCriticalWithoutMFA",
      "Effect": "Deny","Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::ares7-energy-core-data","arn:aws:s3:::ares7-energy-core-data/*",
        "arn:aws:s3:::ares7-life-support-data","arn:aws:s3:::ares7-life-support-data/*",
        "arn:aws:s3:::ares7-access-hub-data","arn:aws:s3:::ares7-access-hub-data/*"
      ],
      "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
    },
    {
      "Sid": "POL001DenyCriticalMFAExpired",
      "Effect": "Deny","Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::ares7-energy-core-data","arn:aws:s3:::ares7-energy-core-data/*",
        "arn:aws:s3:::ares7-life-support-data","arn:aws:s3:::ares7-life-support-data/*",
        "arn:aws:s3:::ares7-access-hub-data","arn:aws:s3:::ares7-access-hub-data/*"
      ],
      "Condition": {"NumericGreaterThan": {"aws:MultiFactorAuthAge": "3600"}}
    },
    {
      "Sid": "POL001DenyIAMAdminWithoutMFA",
      "Effect": "Deny",
      "Action": ["iam:CreateUser","iam:DeleteUser","iam:AttachUserPolicy","iam:CreateRole","iam:DeleteRole"],
      "Resource": "*",
      "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
    }
  ]
}
POLICY_EOF
)
create_policy "ARES7-POL001-MFA-CriticalModules" "$POLICY_POL001" \
  "POL-001: MFA obrigatorio para modulos criticos — max 3600s"

POLICY_POL002=$(cat << 'POLICY_EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "POL002DenyOutsideAres7IPs",
      "Effect": "Deny","Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::ares7-energy-core-data","arn:aws:s3:::ares7-energy-core-data/*",
        "arn:aws:s3:::ares7-life-support-data","arn:aws:s3:::ares7-life-support-data/*",
        "arn:aws:s3:::ares7-access-hub-data","arn:aws:s3:::ares7-access-hub-data/*"
      ],
      "Condition": {
        "NotIpAddress": {"aws:SourceIp": ["10.7.10.0/24","10.7.20.0/24","10.7.50.0/24","172.16.7.0/24"]},
        "Bool": {"aws:ViaAWSService": "false"}
      }
    },
    {
      "Sid": "POL002DenyNonPrimaryRegion",
      "Effect": "Deny",
      "NotAction": ["iam:*","sts:*","cloudfront:*"],
      "Resource": "*",
      "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["us-east-1"]}}
    },
    {
      "Sid": "POL002DenyPublicInternet",
      "Effect": "Deny","Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::ares7-energy-core-data","arn:aws:s3:::ares7-energy-core-data/*",
        "arn:aws:s3:::ares7-life-support-data","arn:aws:s3:::ares7-life-support-data/*"
      ],
      "Condition": {"StringNotLike": {"aws:sourceVpce": "vpce-*"},"Bool": {"aws:ViaAWSService": "false"}}
    }
  ]
}
POLICY_EOF
)
create_policy "ARES7-POL002-Location-TimeBasedAccess" "$POLICY_POL002" \
  "POL-002: Restricao por localizacao — apenas IPs e VPC da Ares-7"

POLICY_POL003=$(cat << 'POLICY_EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "POL003DenyCriticalDeviceNotCompliant",
      "Effect": "Deny","Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::ares7-energy-core-data","arn:aws:s3:::ares7-energy-core-data/*",
        "arn:aws:s3:::ares7-life-support-data","arn:aws:s3:::ares7-life-support-data/*",
        "arn:aws:s3:::ares7-access-hub-data","arn:aws:s3:::ares7-access-hub-data/*"
      ],
      "Condition": {"StringNotEquals": {"aws:PrincipalTag/device-compliance": "true"}}
    },
    {
      "Sid": "POL003DenyCriticalDeviceNotManaged",
      "Effect": "Deny","Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::ares7-energy-core-data","arn:aws:s3:::ares7-energy-core-data/*",
        "arn:aws:s3:::ares7-life-support-data","arn:aws:s3:::ares7-life-support-data/*",
        "arn:aws:s3:::ares7-access-hub-data","arn:aws:s3:::ares7-access-hub-data/*"
      ],
      "Condition": {"StringNotEquals": {"aws:PrincipalTag/device-managed": "true"}}
    },
    {
      "Sid": "POL003DenyDeviceInQuarantine",
      "Effect": "Deny","Action": "*","Resource": "*",
      "Condition": {"StringEquals": {"aws:PrincipalTag/device-quarantine": "true"}}
    },
    {
      "Sid": "POL003RequireHTTPS",
      "Effect": "Deny","Action": "s3:*",
      "Resource": ["arn:aws:s3:::ares7-*","arn:aws:s3:::ares7-*/*"],
      "Condition": {"Bool": {"aws:SecureTransport": "false"}}
    }
  ]
}
POLICY_EOF
)
create_policy "ARES7-POL003-TrustedDevice-Compliance" "$POLICY_POL003" \
  "POL-003: Dispositivo confiavel — MDM compliance obrigatorio"

# =============================================================================
# PASSO 3: Criar IAM Groups
# =============================================================================
log_section "PASSO 3/6 — Criando IAM Groups"

create_group_and_attach() {
  local GROUP="$1"; shift
  local POLICIES=("$@")

  log_info "Criando grupo: $GROUP"
  aws iam create-group --group-name "$GROUP" >/dev/null 2>&1 \
    || log_warn "Grupo $GROUP já existe"

  for POLICY in "${POLICIES[@]}"; do
    log_info "  Anexando: $(basename $POLICY)"
    aws iam attach-group-policy \
      --group-name "$GROUP" \
      --policy-arn "$POLICY" >/dev/null
  done

  log_ok "Grupo $GROUP configurado ✓"
}

BASE_ARN="arn:aws:iam::${AWS_ACCOUNT_ID}:policy"

create_group_and_attach "Ares7-Comandantes" \
  "${BASE_ARN}/ARES7-Comandante-FullAccess" \
  "${BASE_ARN}/ARES7-POL001-MFA-CriticalModules" \
  "${BASE_ARN}/ARES7-POL002-Location-TimeBasedAccess" \
  "${BASE_ARN}/ARES7-POL003-TrustedDevice-Compliance"

create_group_and_attach "Ares7-Engenheiros" \
  "${BASE_ARN}/ARES7-Engenheiro-ModuleAccess" \
  "${BASE_ARN}/ARES7-POL001-MFA-CriticalModules" \
  "${BASE_ARN}/ARES7-POL002-Location-TimeBasedAccess" \
  "${BASE_ARN}/ARES7-POL003-TrustedDevice-Compliance"

create_group_and_attach "Ares7-Cientistas" \
  "${BASE_ARN}/ARES7-Cientista-ResearchAccess" \
  "${BASE_ARN}/ARES7-POL001-MFA-CriticalModules" \
  "${BASE_ARN}/ARES7-POL002-Location-TimeBasedAccess" \
  "${BASE_ARN}/ARES7-POL003-TrustedDevice-Compliance"

create_group_and_attach "Ares7-Visitantes" \
  "${BASE_ARN}/ARES7-Visitante-ReadOnlyRestricted" \
  "${BASE_ARN}/ARES7-POL001-MFA-CriticalModules" \
  "${BASE_ARN}/ARES7-POL002-Location-TimeBasedAccess" \
  "${BASE_ARN}/ARES7-POL003-TrustedDevice-Compliance"

# =============================================================================
# PASSO 4: Criar IAM Users de Exemplo
# =============================================================================
log_section "PASSO 4/6 — Criando Usuários de Exemplo"

create_user_in_group() {
  local USERNAME="$1"
  local GROUP="$2"
  local PERFIL="$3"
  local NIVEL="$4"

  log_info "Criando usuário: $USERNAME → Grupo: $GROUP"

  aws iam create-user \
    --user-name "$USERNAME" \
    --tags \
      "Key=project,Value=ares7" \
      "Key=perfil,Value=$PERFIL" \
      "Key=nivel-confianca,Value=$NIVEL" \
      "Key=device-compliance,Value=true" \
      "Key=device-managed,Value=true" \
      "Key=device-os-patched,Value=true" \
      "Key=device-quarantine,Value=false" \
    >/dev/null 2>&1 || log_warn "Usuário $USERNAME já existe"

  aws iam add-user-to-group \
    --user-name "$USERNAME" \
    --group-name "$GROUP" >/dev/null 2>&1 \
    || log_warn "Usuário $USERNAME já está no grupo $GROUP"

  log_ok "Usuário $USERNAME criado e adicionado ao grupo ✓"
}

create_user_in_group "ares7-comandante-01"    "Ares7-Comandantes" "Comandante" "L5"
create_user_in_group "ares7-engenheiro-e01"   "Ares7-Engenheiros" "Engenheiro" "L4"
create_user_in_group "ares7-engenheiro-v01"   "Ares7-Engenheiros" "Engenheiro" "L4"
create_user_in_group "ares7-cientista-c07"    "Ares7-Cientistas"  "Cientista"  "L3"
create_user_in_group "ares7-visitante-v99"    "Ares7-Visitantes"  "Visitante"  "L1"

# =============================================================================
# PASSO 5: Habilitar CloudTrail (Auditoria = SIEM)
# =============================================================================
log_section "PASSO 5/6 — Habilitando CloudTrail (Auditoria/SIEM)"

TRAIL_BUCKET="${PREFIX}-cloudtrail-logs-${AWS_ACCOUNT_ID}"

log_info "Criando bucket de logs CloudTrail: $TRAIL_BUCKET"
aws s3api create-bucket \
  --bucket "$TRAIL_BUCKET" \
  --region "$REGION" >/dev/null 2>&1 || log_warn "Bucket de logs já existe"

aws s3api put-bucket-versioning \
  --bucket "$TRAIL_BUCKET" \
  --versioning-configuration Status=Enabled >/dev/null

aws s3api put-public-access-block \
  --bucket "$TRAIL_BUCKET" \
  --public-access-block-configuration \
    "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true" >/dev/null

# Política do bucket de logs
aws s3api put-bucket-policy \
  --bucket "$TRAIL_BUCKET" \
  --policy "{
    \"Version\": \"2012-10-17\",
    \"Statement\": [
      {
        \"Sid\": \"AWSCloudTrailAclCheck\",
        \"Effect\": \"Allow\",
        \"Principal\": {\"Service\": \"cloudtrail.amazonaws.com\"},
        \"Action\": \"s3:GetBucketAcl\",
        \"Resource\": \"arn:aws:s3:::${TRAIL_BUCKET}\"
      },
      {
        \"Sid\": \"AWSCloudTrailWrite\",
        \"Effect\": \"Allow\",
        \"Principal\": {\"Service\": \"cloudtrail.amazonaws.com\"},
        \"Action\": \"s3:PutObject\",
        \"Resource\": \"arn:aws:s3:::${TRAIL_BUCKET}/AWSLogs/${AWS_ACCOUNT_ID}/*\",
        \"Condition\": {\"StringEquals\": {\"s3:x-amz-acl\": \"bucket-owner-full-control\"}}
      }
    ]
  }" >/dev/null

log_info "Criando CloudTrail: ares7-security-trail"
aws cloudtrail create-trail \
  --name "ares7-security-trail" \
  --s3-bucket-name "$TRAIL_BUCKET" \
  --include-global-service-events \
  --is-multi-region-trail \
  --enable-log-file-validation \
  --tags-list \
    "Key=project,Value=ares7" \
    "Key=type,Value=siem-audit" \
  >/dev/null 2>&1 || log_warn "CloudTrail já existe"

aws cloudtrail start-logging --name "ares7-security-trail" >/dev/null 2>&1
log_ok "CloudTrail ares7-security-trail ativo ✓"

# =============================================================================
# PASSO 6: Habilitar GuardDuty (Detecção de Ameaças = SIEM)
# =============================================================================
log_section "PASSO 6/6 — Habilitando GuardDuty (Detecção de Ameaças)"

log_info "Habilitando GuardDuty na região $REGION"
aws guardduty create-detector \
  --enable \
  --finding-publishing-frequency FIFTEEN_MINUTES \
  --tags \
    "project=ares7" \
    "type=siem-threat-detection" \
  >/dev/null 2>&1 || log_warn "GuardDuty já está habilitado"

log_ok "GuardDuty habilitado ✓"

# =============================================================================
# RESUMO FINAL
# =============================================================================
log_section "DEPLOY CONCLUÍDO ✓"

echo -e "${GREEN}"
echo "  ╔══════════════════════════════════════════════╗"
echo "  ║   ARES-7 IAM — Deploy Completo               ║"
echo "  ╠══════════════════════════════════════════════╣"
echo "  ║  Buckets S3      : 6 módulos criados          ║"
echo "  ║  Políticas IAM   : 7 criadas (4 RBAC + 3 cond)║"
echo "  ║  Grupos IAM      : 4 criados                  ║"
echo "  ║  Usuários        : 5 criados e atribuídos      ║"
echo "  ║  CloudTrail      : Auditoria ativa             ║"
echo "  ║  GuardDuty       : Detecção de ameaças ativa   ║"
echo "  ╚══════════════════════════════════════════════╝"
echo -e "${NC}"

log_info "Próximos passos recomendados:"
echo "  1. Configure MFA para cada usuário no Console AWS"
echo "  2. Crie VPC + Endpoints para os buckets (POL-002)"
echo "  3. Configure AWS IAM Identity Center (SSO) com o IdP"
echo "  4. Injete as session tags do dispositivo via IdP/MDM"
echo "  5. Configure alertas SNS no GuardDuty → email do Comandante"
echo ""
log_ok "Zero Trust Ares-7 operacional. Never Trust, Always Verify."
