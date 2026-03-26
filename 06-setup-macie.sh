#!/bin/bash
set -e

# ─────────────────────────────────────────────
#  06-setup-macie.sh
#  Activa el descubrimiento de datos sensibles:
#    1. Habilitar Macie
#    2. Crear bucket S3 con datos de muestra
#    3. Lanzar un discovery job sobre el bucket
#    4. EventBridge rule → SNS para alertas
#
#  JSON templates en: macie/
#  sample-sensitive-data.json contiene datos
#  FALSOS para demostrar la deteccion.
#
#  Uso:
#    chmod +x 06-setup-macie.sh
#    ./06-setup-macie.sh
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

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONF_FILE="${SCRIPT_DIR}/config.env"
MACIE_DIR="${SCRIPT_DIR}/macie"

[ ! -f "$CONF_FILE" ] && log_error "config.env not found"
[ ! -d "$MACIE_DIR" ] && log_error "macie/ directory not found at: ${MACIE_DIR}"

for f in finding-rule.json sample-sensitive-data.json; do
  [ ! -f "${MACIE_DIR}/${f}" ] && log_error "Missing template: macie/${f}"
done

source "$CONF_FILE"
R="--region ${AWS_REGION}"

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║      06 — Macie setup                    ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""

AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
BUCKET_NAME="${MACIE_BUCKET:-security-exercise-macie-${AWS_ACCOUNT_ID}}"

log_info "Region      : ${AWS_REGION}"
log_info "Bucket      : ${BUCKET_NAME}"
log_info "Alarm       : ${MACIE_ALARM_NAME}"

# ── 1. Enable Macie ───────────────────────────
log_step "1/4 — Enabling Macie..."

MACIE_STATUS=$(aws macie2 get-macie-session $R \
  --query 'status' --output text 2>/dev/null || echo "NOT_FOUND")

if [ "$MACIE_STATUS" = "ENABLED" ]; then
  log_warn "Macie already enabled."
elif [ "$MACIE_STATUS" = "PAUSED" ]; then
  aws macie2 enable-macie $R --status ENABLED
  log_success "Macie re-enabled (was paused)."
else
  aws macie2 enable-macie $R \
    --finding-publishing-frequency FIFTEEN_MINUTES
  log_success "Macie enabled."
  log_info "  Finding publish frequency: every 15 minutes"
  log_info "  Free trial: 30 days"
fi

# ── 2. S3 bucket with sample sensitive data ───
log_step "2/4 — Creating S3 bucket with sample sensitive data..."

EXISTING_BUCKET=$(aws s3api head-bucket \
  --bucket "${BUCKET_NAME}" 2>/dev/null && echo "exists" || echo "")

if [ -n "$EXISTING_BUCKET" ]; then
  log_warn "Bucket already exists: ${BUCKET_NAME}"
else
  if [ "${AWS_REGION}" = "us-east-1" ]; then
    aws s3api create-bucket \
      --bucket "${BUCKET_NAME}" \
      --region "${AWS_REGION}"
  else
    aws s3api create-bucket \
      --bucket "${BUCKET_NAME}" \
      --region "${AWS_REGION}" \
      --create-bucket-configuration LocationConstraint="${AWS_REGION}"
  fi
  log_success "Bucket created: ${BUCKET_NAME}"

  aws s3api put-public-access-block \
    --bucket "${BUCKET_NAME}" \
    --public-access-block-configuration \
      BlockPublicAcls=true,IgnorePublicAcls=true,\
BlockPublicPolicy=true,RestrictPublicBuckets=true
  log_info "  Public access blocked."
fi

# Upload sample file with fake sensitive data
aws s3 cp \
  "${MACIE_DIR}/sample-sensitive-data.json" \
  "s3://${BUCKET_NAME}/sample-sensitive-data.json" \
  $R
log_success "Sample file uploaded: s3://${BUCKET_NAME}/sample-sensitive-data.json"
log_info "  Contains: fake credit card, SSN, email, AWS key pattern"
log_info "  Purpose : trigger Macie sensitive data findings"

# ── 3. Macie discovery job ────────────────────
log_step "3/4 — Launching Macie sensitive data discovery job..."

JOB_NAME="${PROJECT_NAME}-discovery-job"

EXISTING_JOB=$(aws macie2 list-classification-jobs $R \
  --filter-criteria \
    '{"includes":{"name":[{"comparator":"EQ","values":["'"${JOB_NAME}"'"]}]}}' \
  --query 'items[0].jobId' --output text 2>/dev/null | \
  grep -v "None" || echo "")

if [ -n "$EXISTING_JOB" ]; then
  log_warn "Discovery job already exists: ${EXISTING_JOB}"
else
  JOB_ID=$(aws macie2 create-classification-job $R \
    --name "${JOB_NAME}" \
    --job-type ONE_TIME \
    --s3-job-definition \
      "bucketDefinitions=[{accountId=${AWS_ACCOUNT_ID},buckets=[${BUCKET_NAME}]}]" \
    --description "Scan ${BUCKET_NAME} for sensitive data" \
    --query 'jobId' --output text)
  log_success "Discovery job launched: ${JOB_ID}"
  log_info "  Type   : ONE_TIME scan"
  log_info "  Target : s3://${BUCKET_NAME}"
  log_info "  Results appear in Macie → Findings within a few minutes"
fi

# ── 4. EventBridge rule → SNS ─────────────────
log_step "4/4 — Creating EventBridge rule for Macie findings..."

RULE_NAME="${PROJECT_NAME}-macie-findings"

EXISTING_RULE=$(aws events describe-rule $R \
  --name "${RULE_NAME}" \
  --query 'Name' --output text 2>/dev/null || echo "NOT_FOUND")

SNS_ARN=$(aws sns list-topics $R \
  --query "Topics[?contains(TopicArn,'${PROJECT_NAME}-alerts')].TopicArn | [0]" \
  --output text 2>/dev/null | grep -v "None" || echo "")

if [ -z "$SNS_ARN" ]; then
  SNS_ARN=$(aws sns create-topic $R \
    --name "${PROJECT_NAME}-alerts" \
    --query 'TopicArn' --output text)
fi

if [ "$EXISTING_RULE" != "NOT_FOUND" ]; then
  log_warn "EventBridge rule already exists: ${RULE_NAME}"
else
  EVENT_PATTERN=$(cat "${MACIE_DIR}/finding-rule.json")

  aws events put-rule $R \
    --name "${RULE_NAME}" \
    --event-pattern "${EVENT_PATTERN}" \
    --state ENABLED \
    --description "Routes Macie High and Critical findings to SNS"
  log_success "EventBridge rule created: ${RULE_NAME}"

  aws sns add-permission $R \
    --topic-arn "${SNS_ARN}" \
    --label "EventBridgeMacie" \
    --aws-account-id "${AWS_ACCOUNT_ID}" \
    --action-name Publish 2>/dev/null || true

  aws events put-targets $R \
    --rule "${RULE_NAME}" \
    --targets "Id=SNSTarget,Arn=${SNS_ARN}"
  log_success "EventBridge → SNS target configured."
fi

# ── Summary ───────────────────────────────────
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║  06 — Macie setup completed              ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_success "Macie       : ENABLED"
log_success "Sample data : s3://${BUCKET_NAME}/sample-sensitive-data.json"
log_success "Discovery   : ${JOB_NAME} (ONE_TIME)"
log_success "EventBridge : ${RULE_NAME}"
echo ""
echo -e "${CYAN}${BOLD}── How to verify in the AWS Console ────────────────${NC}"
echo ""
echo -e "  ${BOLD}1. Macie status${NC}"
echo -e "     Macie → Summary"
echo -e "     ${YELLOW}→ Status: Enabled · Buckets monitored: shown${NC}"
echo ""
echo -e "  ${BOLD}2. Discovery job${NC}"
echo -e "     Macie → Jobs → '${JOB_NAME}'"
echo -e "     ${YELLOW}→ Status: Running then Complete · Objects scanned: 1${NC}"
echo ""
echo -e "  ${BOLD}3. Findings${NC}"
echo -e "     Macie → Findings"
echo -e "     ${YELLOW}→ Should show findings for: credit card, SSN, AWS credentials${NC}"
echo -e "     ${YELLOW}→ Each finding shows exact S3 path and data type detected${NC}"
echo ""
echo -e "  ${BOLD}4. S3 bucket${NC}"
echo -e "     S3 → '${BUCKET_NAME}' → sample-sensitive-data.json"
echo -e "     ${YELLOW}→ Contains fake PII — safe to inspect, nothing real${NC}"
echo ""
echo -e "  ${BOLD}5. EventBridge rule${NC}"
echo -e "     EventBridge → Rules → '${RULE_NAME}'"
echo -e "     ${YELLOW}→ State: Enabled · Target: SNS${NC}"
echo ""