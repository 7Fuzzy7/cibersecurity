# ARES-7 | AWS IAM Zero Trust — GS2026.1 | FIAP
## Arquitetura de Segurança para Infraestrutura Crítica: Colônia Espacial Ares-7

> **"Never Trust, Always Verify"** — Princípio Zero Trust

---

## 📁 Estrutura de Arquivos

```
ares7-iam/
├── iam_rbac_policies.json        → Políticas RBAC dos 4 perfis (JSON comentado)
├── conditional_policies.json     → 3 políticas condicionais (MFA, Localização, Dispositivo)
├── iam_roles_groups_scp.json     → Roles, Groups, Trust Policies e SCP
├── deploy.sh                     → Script AWS CLI — deploy completo em 1 comando
├── terraform/
│   └── main.tf                   → Versão Terraform (Infrastructure as Code)
└── README.md                     → Este arquivo
```

---

## 🧠 Arquitetura IAM — Visão Geral

```
                    ┌─────────────────────────────────┐
                    │         AWS IAM Identity         │
                    │   (Access Hub — VLAN 50)         │
                    └────────────────┬────────────────┘
                                     │
              ┌──────────────────────┼──────────────────────┐
              │                      │                       │
    ┌─────────▼──────┐   ┌──────────▼──────┐   ┌──────────▼──────┐
    │   POL-001 MFA  │   │  POL-002 Local  │   │  POL-003 Device │
    │  (máx. 3600s)  │   │  (IP + VPC)     │   │  (MDM tags)     │
    └────────────────┘   └─────────────────┘   └─────────────────┘
                                     │
              ┌──────────────────────┼──────────────────────┐
              │          │           │           │           │
    ┌─────────▼──┐ ┌─────▼──┐ ┌─────▼──┐ ┌─────▼──┐
    │Comandante  │ │Engenh. │ │Cientis.│ │Visitant│
    │  (L5/RBAC) │ │(L4/RBAC│ │(L3/RBAC│ │(L1/RBAC│
    └────────────┘ └────────┘ └────────┘ └────────┘
              │          │           │           │
    ┌─────────▼──────────▼───────────▼───────────▼─────────┐
    │              S3 Buckets — Módulos Ares-7               │
    │  energy-core | life-support | commlink | research-lab  │
    │  access-hub  | logistics-bay                           │
    └───────────────────────────────────────────────────────┘
```

---

## 👥 Perfis RBAC e Permissões

| Perfil | Nível | Energy Core | Life Support | CommLink | Research Lab | Access Hub | Logistics Bay |
|--------|-------|:-----------:|:------------:|:--------:|:------------:|:----------:|:-------------:|
| **Comandante** | L5 | ✅ TOTAL | ✅ TOTAL | ✅ TOTAL | ✅ TOTAL | ✅ TOTAL | ✅ TOTAL |
| **Engenheiro** | L4 | ✅ TOTAL | ✅ TOTAL | ❌ | ❌ | ❌ | 👁️ LEITURA |
| **Cientista** | L3 | ❌ | ❌ | 👁️ LEITURA | ✅ TOTAL | ❌ | 👁️ LEITURA |
| **Visitante** | L1 | ❌ | ❌ | ❌ | 👁️ público | ❌ | ❌ |

---

## 🔐 3 Políticas Condicionais

### POL-001 — MFA Obrigatório (`ARES7-POL001-MFA-CriticalModules`)
- **Módulos alvo:** Energy Core, Life Support, Access Hub (CRÍTICOS)
- **Regra:** Nega acesso se `aws:MultiFactorAuthPresent = false`
- **Regra:** Nega acesso se `aws:MultiFactorAuthAge > 3600` (MFA com mais de 1 hora)
- **Afeta:** TODOS os perfis sem exceção
- **Também protege:** operações IAM Admin (criar/deletar usuários e roles)

### POL-002 — Restrição por Localização (`ARES7-POL002-Location-TimeBasedAccess`)
- **Regra 1:** Nega acesso de IPs fora da rede Ares-7 (`NotIpAddress`)
  - Redes permitidas: `10.7.10-60.0/24` (VLANs dos módulos) + `172.16.7.0/24` (gerência)
- **Regra 2:** Nega acesso de outras regiões AWS (`StringNotEquals aws:RequestedRegion`)
- **Regra 3:** Módulos críticos só via VPC Endpoint (sem internet pública)
- **Regra 4:** Bloqueia qualquer requisição HTTP (apenas HTTPS/TLS)

### POL-003 — Dispositivo Confiável (`ARES7-POL003-TrustedDevice-Compliance`)
- **Mecanismo:** Usa `aws:PrincipalTag` injetadas pelo IdP/MDM no momento do login SSO
- **Regra 1:** Nega se `device-compliance ≠ true` (dispositivo não-conforme)
- **Regra 2:** Nega se `device-managed ≠ true` (dispositivo não registrado no MDM)
- **Regra 3:** Nega se `device-quarantine = true` (dispositivo isolado, ex: RB-04)
- **Como funciona na prática:**
  1. Usuário faz login via AWS IAM Identity Center (SSO)
  2. O IdP verifica o dispositivo no MDM antes de autenticar
  3. Se aprovado, injeta as tags `device-compliance=true`, `device-managed=true` na sessão
  4. A policy verifica essas tags — sem elas, DENY automático

---

## 🚀 Como Fazer o Deploy

### Opção A — Script AWS CLI (mais simples)

```bash
# 1. Configure suas credenciais AWS
aws configure

# 2. Exporte seu Account ID
export AWS_ACCOUNT_ID="123456789012"
export AWS_REGION="us-east-1"

# 3. Execute o script
chmod +x deploy.sh
./deploy.sh
```

**O script cria automaticamente:**
- ✅ 6 buckets S3 (um por módulo) com criptografia AES-256 e versionamento
- ✅ 7 políticas IAM (4 RBAC + 3 condicionais)
- ✅ 4 grupos IAM com políticas anexadas
- ✅ 5 usuários de exemplo adicionados aos grupos
- ✅ CloudTrail ativo (auditoria/SIEM)
- ✅ GuardDuty ativo (detecção de ameaças/SIEM)

---

### Opção B — Terraform (Infrastructure as Code)

```bash
# 1. Entre na pasta terraform
cd terraform/

# 2. Inicialize o Terraform
terraform init

# 3. Visualize o que será criado (sem executar)
terraform plan -var="aws_account_id=123456789012"

# 4. Execute o deploy
terraform apply -var="aws_account_id=123456789012"

# Para destruir tudo (ambiente de testes)
terraform destroy -var="aws_account_id=123456789012"
```

---

## 📋 Aplicar as Políticas Manualmente (Console AWS)

Se preferir usar o Console da AWS sem rodar scripts:

### Passo 1 — Criar as Políticas
1. Acesse **IAM → Policies → Create Policy**
2. Clique na aba **JSON**
3. Cole o conteúdo de cada `Statement` do `iam_rbac_policies.json`
4. Nomeie exatamente como: `ARES7-Comandante-FullAccess`, `ARES7-Engenheiro-ModuleAccess`, etc.

### Passo 2 — Criar os Grupos
1. Acesse **IAM → User groups → Create group**
2. Crie: `Ares7-Comandantes`, `Ares7-Engenheiros`, `Ares7-Cientistas`, `Ares7-Visitantes`
3. Em cada grupo, anexe as políticas correspondentes (RBAC + as 3 condicionais)

### Passo 3 — Criar Usuários e Adicionar aos Grupos
1. Acesse **IAM → Users → Create user**
2. Crie os usuários e adicione ao grupo correto
3. Adicione as **tags obrigatórias** em cada usuário:
   - `device-compliance` = `true`
   - `device-managed` = `true`
   - `device-os-patched` = `true`
   - `device-quarantine` = `false`
   - `perfil` = `Comandante` (ou o perfil correto)

### Passo 4 — Habilitar MFA
1. Para cada usuário: **IAM → Users → [nome] → Security credentials → Assign MFA device**
2. Escolha **Authenticator app** (Google Authenticator, Authy, etc.)
3. Escaneie o QR Code e confirme dois códigos consecutivos

---

## 🔍 Como Testar as Políticas

### Teste 1 — Verificar se MFA está funcionando (POL-001)
```bash
# Tente acessar o bucket do Energy Core SEM MFA ativo
# Esperado: AccessDenied

aws s3 ls s3://ares7-energy-core-data \
  --profile ares7-engenheiro-e01

# Resultado esperado:
# An error occurred (AccessDenied) when calling the ListObjectsV2 operation
```

### Teste 2 — Verificar RBAC (Cientista tentando Energy Core)
```bash
# Cientista não tem permissão para Energy Core
# Esperado: AccessDenied

aws s3 ls s3://ares7-energy-core-data \
  --profile ares7-cientista-c07

# Resultado esperado:
# An error occurred (AccessDenied) — RBAC Deny explícito
```

### Teste 3 — Usar IAM Policy Simulator
```bash
# Simula se o usuário teria permissão para uma ação
aws iam simulate-principal-policy \
  --policy-source-arn "arn:aws:iam::ACCOUNT_ID:user/ares7-cientista-c07" \
  --action-names "s3:GetObject" \
  --resource-arns "arn:aws:s3:::ares7-energy-core-data/test.txt"

# Resultado esperado:
# "EvalDecision": "explicitDeny"  ← Bloqueado pelo RBAC
```

### Teste 4 — Verificar tags de dispositivo (POL-003)
```bash
# Ver as tags atuais de um usuário
aws iam list-user-tags --user-name ares7-cientista-c07

# Simular dispositivo em quarentena (coloca tag)
aws iam tag-user \
  --user-name ares7-cientista-c07 \
  --tags Key=device-quarantine,Value=true

# Agora qualquer acesso será bloqueado pela POL-003
# Para reverter:
aws iam tag-user \
  --user-name ares7-cientista-c07 \
  --tags Key=device-quarantine,Value=false
```

---

## 📊 Monitoramento — CloudTrail + GuardDuty

Após o deploy, você pode monitorar todos os acessos via:

```bash
# Ver eventos recentes de IAM (últimas 1 hora)
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRole \
  --start-time $(date -d '1 hour ago' -u +%Y-%m-%dT%H:%M:%SZ) \
  --region us-east-1

# Ver tentativas de acesso negado ao S3
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventName,AttributeValue=GetObject \
  --start-time $(date -d '1 hour ago' -u +%Y-%m-%dT%H:%M:%SZ) \
  --region us-east-1 \
  | python3 -c "
import json,sys
events = json.load(sys.stdin)['Events']
denied = [e for e in events if 'AccessDenied' in e.get('CloudTrailEvent','')]
print(f'Acessos negados: {len(denied)}')
for e in denied[:5]:
    ct = json.loads(e['CloudTrailEvent'])
    print(f\"  {e['EventTime']} | {ct.get('userIdentity',{}).get('userName','?')} → {ct.get('requestParameters',{}).get('bucketName','?')}\")
"

# Ver findings do GuardDuty (ameaças detectadas)
DETECTOR_ID=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
aws guardduty list-findings \
  --detector-id "$DETECTOR_ID" \
  --finding-criteria '{"Criterion":{"severity":{"Gte":4}}}'
```

---

## 🗂️ Mapeamento Diagrama → Código AWS

| Elemento do Diagrama | Implementação AWS |
|---|---|
| **IAM (Identidades)** | IAM Users + Groups + Tags de sessão |
| **Autenticação Forte (MFA)** | `aws:MultiFactorAuthPresent=true` + `aws:MultiFactorAuthAge<3600` |
| **Políticas Zero Trust / PEP** | IAM Policies com Effect:Deny explícito |
| **Conformidade do Dispositivo** | `aws:PrincipalTag/device-compliance` (injetado pelo IdP) |
| **Microsegmentação / VLANs** | Buckets S3 separados + VPC Endpoints por módulo |
| **Filtragem de Tráfego** | `aws:SourceIp` + `aws:SourceVpc` + `aws:SecureTransport` |
| **SIEM / Monitoramento** | CloudTrail + GuardDuty + SNS Alerts |
| **JIT & Controle de Versões** | `aws:MultiFactorAuthAge` + STS AssumeRole com MaxSessionDuration |
| **Telemetria / Avaliações** | CloudWatch + CloudTrail + GuardDuty Findings |
| **Avaliação Contínua** | GuardDuty (15 min) + CloudTrail (tempo real) |

---

## ⚠️ Importante para o Trabalho Acadêmico

1. **Substitua `ACCOUNT_ID`** pelo seu AWS Account ID real em todos os ARNs
2. **VPC ID** (`vpc-ares7colonia0001`) é fictício — substitua pelo ID da sua VPC
3. **IPs da Ares-7** (`10.7.x.0/24`) são fictícios para o cenário — use IPs reais no deploy
4. As **tags de dispositivo** (`device-compliance`, `device-managed`) precisam ser injetadas pelo IdP (AWS IAM Identity Center + Okta/Azure AD) — no trabalho acadêmico, podem ser definidas manualmente via `aws iam tag-user`
5. O deploy completo leva aproximadamente **5-10 minutos**
6. Para ambiente de testes: use `terraform destroy` ou delete os recursos manualmente para evitar custos

---

## 📚 Referências

- [AWS IAM Policies Documentation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html)
- [AWS IAM Condition Keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html)
- [AWS IAM Roles Anywhere](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/introduction.html)
- [NIST SP 800-207 — Zero Trust Architecture](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf)
- [FIAP — Aula 01: Cyber Security — Visão Geral (Carlos Siqueira, 2026)](https://fiap.com.br)
- [MITRE ATT&CK Framework](https://attack.mitre.org)

---

*FIAP — Engenharia da Computação | GS2026.1 | Professor Carlos Siqueira*
*Zero Trust Architecture — Colônia Espacial Ares-7*
