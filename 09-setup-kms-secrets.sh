#!/bin/bash
set -e

# ─────────────────────────────────────────────
#  09-setup-kms-secrets.sh
#  Configura cifrado y gestion de secretos:
#    1. KMS customer managed key (CMK)
#    2. Key alias legible
#    3. Secrets Manager secret cifrado con la CMK
#    4. Muestra como la app leeria el secreto
#
#  JSON templates en: kms/
#
#  Uso:
#    chmod +x 09-setup-kms-secrets.sh
#    ./09-setup-kms-secrets.sh
#
#  Configuracion en: config.env
# ─────────────────────────────────────────────

GREEN='\033[0;32m'; BLUE='\033[0;34m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; RED='\033[0;31m'; BOLD='\033[1m'; NC='\033[0m'

log_info()    { echo -e "${BLUE}[INFO]${NC}  $1"; }
log_success() { echo -e "${GREEN}[OK]${NC}    $1"; }
log_warn()    { echo -e "${YELLOW}[WARN]${NC}  $1"; }
log_step()    { echo -e "\n${CYAN}${BOLD}> $1${NC}"; }
log_error()   { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

render_template() {
  local file="$1"; shift
  local content
  content=$(cat "$file")
  while [ $# -ge 2 ]; do
    content="${content//\{\{$1\}\}/$2}"
    shift 2
  done
  echo "$content"
}

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONF_FILE="${SCRIPT_DIR}/config.env"
KMS_DIR="${SCRIPT_DIR}/kms"

[ ! -f "$CONF_FILE" ] && log_error "config.env not found"
[ ! -d "$KMS_DIR"   ] && log_error "kms/ directory not found at: ${KMS_DIR}"

for f in key-policy.json secret-value.json; do
  [ ! -f "${KMS_DIR}/${f}" ] && log_error "Missing template: kms/${f}"
done

source "$CONF_FILE"
R="--region ${AWS_REGION}"

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║      09 — KMS + Secrets Manager          ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""

AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
ALIAS_NAME="alias/${KMS_KEY_ALIAS}"

log_info "Region      : ${AWS_REGION}"
log_info "Key alias   : ${ALIAS_NAME}"
log_info "Secret name : ${SECRET_NAME}"

# ── 1. KMS Customer Managed Key ───────────────
log_step "1/3 — Creating KMS Customer Managed Key..."

EXISTING_KEY=$(aws kms describe-key $R \
  --key-id "${ALIAS_NAME}" \
  --query 'KeyMetadata.KeyId' \
  --output text 2>/dev/null || echo "NOT_FOUND")

if [ "$EXISTING_KEY" != "NOT_FOUND" ]; then
  KEY_ID="$EXISTING_KEY"
  KEY_ARN=$(aws kms describe-key $R \
    --key-id "${ALIAS_NAME}" \
    --query 'KeyMetadata.Arn' --output text)
  log_warn "KMS key already exists: ${KEY_ID}"
  # Always ensure rotation is enabled even on existing keys
  aws kms enable-key-rotation $R --key-id "${KEY_ID}" 2>/dev/null && \
    log_success "Key rotation confirmed enabled." || true
else
  KEY_POLICY=$(render_template "${KMS_DIR}/key-policy.json" \
    AWS_ACCOUNT_ID "${AWS_ACCOUNT_ID}" \
    IAM_ROLE_NAME "${IAM_ROLE_NAME}")

  KEY_ID=$(aws kms create-key $R \
    --description "CMK for ${PROJECT_NAME} — encrypts secrets and sensitive data" \
    --key-usage ENCRYPT_DECRYPT \
    --key-spec SYMMETRIC_DEFAULT \
    --policy "${KEY_POLICY}" \
    --query 'KeyMetadata.KeyId' \
    --output text)

  KEY_ARN=$(aws kms describe-key $R \
    --key-id "${KEY_ID}" \
    --query 'KeyMetadata.Arn' --output text)

  log_success "KMS key created: ${KEY_ID}"
  log_info "  Type    : SYMMETRIC_DEFAULT (AES-256-GCM)"
  log_info "  Usage   : ENCRYPT_DECRYPT"
  log_info "  Origin  : AWS_KMS (key material never leaves AWS)"
  log_info "  Access  : root account + EC2 role (decrypt only)"

  # Enable automatic key rotation (every year)
  aws kms enable-key-rotation $R --key-id "${KEY_ID}"
  log_success "Automatic key rotation enabled (every 365 days)."

  # Create alias
  aws kms create-alias $R \
    --alias-name "${ALIAS_NAME}" \
    --target-key-id "${KEY_ID}"
  log_success "Key alias created: ${ALIAS_NAME}"
fi

# Save key info to config
grep -q "^KMS_KEY_ID=" "$CONF_FILE" && \
  sed -i "s|^KMS_KEY_ID=.*|KMS_KEY_ID=\"${KEY_ID}\"|" "$CONF_FILE" || \
  echo "KMS_KEY_ID=\"${KEY_ID}\"" >> "$CONF_FILE"
grep -q "^KMS_KEY_ARN=" "$CONF_FILE" && \
  sed -i "s|^KMS_KEY_ARN=.*|KMS_KEY_ARN=\"${KEY_ARN}\"|" "$CONF_FILE" || \
  echo "KMS_KEY_ARN=\"${KEY_ARN}\"" >> "$CONF_FILE"

# ── 2. Secrets Manager secret ─────────────────
log_step "2/3 — Creating Secrets Manager secret..."

EXISTING_SECRET=$(aws secretsmanager describe-secret $R \
  --secret-id "${SECRET_NAME}" \
  --query 'Name' --output text 2>/dev/null || echo "NOT_FOUND")

if [ "$EXISTING_SECRET" != "NOT_FOUND" ]; then
  log_warn "Secret already exists: ${SECRET_NAME}"
  SECRET_ARN=$(aws secretsmanager describe-secret $R \
    --secret-id "${SECRET_NAME}" \
    --query 'ARN' --output text)
else
  SECRET_VALUE=$(cat "${KMS_DIR}/secret-value.json")

  SECRET_ARN=$(aws secretsmanager create-secret $R \
    --name "${SECRET_NAME}" \
    --description "App credentials for ${PROJECT_NAME} — encrypted with CMK" \
    --kms-key-id "${KEY_ID}" \
    --secret-string "${SECRET_VALUE}" \
    --query 'ARN' --output text)

  log_success "Secret created: ${SECRET_ARN}"
  log_info "  Encrypted with : ${ALIAS_NAME} (our CMK)"
  log_info "  Contents       : db credentials + api key (placeholder values)"
  log_info "  Access         : only roles/users with kms:Decrypt permission"
fi

grep -q "^SECRET_ARN=" "$CONF_FILE" && \
  sed -i "s|^SECRET_ARN=.*|SECRET_ARN=\"${SECRET_ARN}\"|" "$CONF_FILE" || \
  echo "SECRET_ARN=\"${SECRET_ARN}\"" >> "$CONF_FILE"

# ── 3. Show how the app retrieves the secret ──
log_step "3/3 — Demonstrating secret retrieval..."

log_info "Retrieving secret via CLI (simulates what the app SDK does)..."
echo ""

RETRIEVED=$(aws secretsmanager get-secret-value $R \
  --secret-id "${SECRET_NAME}" \
  --query 'SecretString' \
  --output text)

echo -e "${CYAN}  Secret value (decrypted on the fly by KMS):${NC}"
echo "$RETRIEVED" | python3 -c "
import json, sys
data = json.load(sys.stdin)
for k, v in data.items():
    print(f'  {k}: {v}')
"
echo ""
log_success "Secret retrieved and decrypted successfully."
log_info "  In the app this would be: AWS SDK → GetSecretValue → KMS Decrypt → value"
log_info "  Zero credentials stored in code or environment variables"

# ── Summary ───────────────────────────────────
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║  09 — KMS + Secrets Manager completed    ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_success "KMS key     : ${KEY_ID}"
log_success "Key alias   : ${ALIAS_NAME}"
log_success "Secret      : ${SECRET_NAME}"
log_success "Secret ARN  : ${SECRET_ARN}"
echo ""
echo -e "${CYAN}${BOLD}── How to verify in the AWS Console ────────────────${NC}"
echo ""
echo -e "  ${BOLD}1. KMS key${NC}"
echo -e "     KMS → Customer managed keys → search '${KMS_KEY_ALIAS}'"
echo -e "     ${YELLOW}→ Status: Enabled · Key rotation: Enabled${NC}"
echo -e "     ${YELLOW}→ Key policy tab: root + EC2 role have access${NC}"
echo -e "     ${YELLOW}→ Cryptographic configuration: SYMMETRIC_DEFAULT · AES-256${NC}"
echo ""
echo -e "  ${BOLD}2. Secrets Manager${NC}"
echo -e "     Secrets Manager → Secrets → search '${SECRET_NAME}'"
echo -e "     ${YELLOW}→ Encryption key: ${ALIAS_NAME}${NC}"
echo -e "     ${YELLOW}→ Retrieve secret value → shows decrypted JSON${NC}"
echo -e "     ${YELLOW}→ Rotation: not configured (would need a Lambda for DB rotation)${NC}"
echo ""
echo -e "  ${BOLD}3. CloudTrail audit${NC}"
echo -e "     CloudTrail → Event history → filter: Event name = Decrypt"
echo -e "     ${YELLOW}→ Every GetSecretValue call triggers a KMS Decrypt${NC}"
echo -e "     ${YELLOW}→ Full audit trail: who retrieved the secret, when, from where${NC}"
echo ""
echo -e "  ${BOLD}4. Exam tips${NC}"
echo -e "     ${YELLOW}→ KMS CMK: you control the key policy · AWS manages the hardware${NC}"
echo -e "     ${YELLOW}→ AWS managed key: AWS controls rotation · simpler but less control${NC}"
echo -e "     ${YELLOW}→ Secrets Manager vs SSM Parameter Store:${NC}"
echo -e "     ${YELLOW}   Secrets Manager = auto-rotation + cross-account · costs \$0.40/secret/month${NC}"
echo -e "     ${YELLOW}   SSM Parameter Store = free tier available · no auto-rotation${NC}"
echo ""