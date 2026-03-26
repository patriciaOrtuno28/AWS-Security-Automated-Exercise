#!/bin/bash
set -e

# ─────────────────────────────────────────────
#  05-setup-inspector.sh
#  Activa el escaneo de vulnerabilidades con Inspector:
#    1. Habilitar Inspector v2 para EC2 + ECR
#    2. CloudWatch alarm para findings criticos
#    3. EventBridge rule → SNS para alertas inmediatas
#
#  JSON templates en: inspector/
#
#  Uso:
#    chmod +x 05-setup-inspector.sh
#    ./05-setup-inspector.sh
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
INSP_DIR="${SCRIPT_DIR}/inspector"

[ ! -f "$CONF_FILE" ] && log_error "config.env not found"
[ ! -d "$INSP_DIR"  ] && log_error "inspector/ directory not found at: ${INSP_DIR}"
[ ! -f "${INSP_DIR}/finding-rule.json" ] && \
  log_error "Missing template: inspector/finding-rule.json"

source "$CONF_FILE"
R="--region ${AWS_REGION}"

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║      05 — Inspector setup                ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""

AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)

log_info "Region      : ${AWS_REGION}"
log_info "Alarm       : ${INSPECTOR_ALARM_NAME}"
log_info "Account     : ${AWS_ACCOUNT_ID}"

# ── 1. Enable Inspector v2 ────────────────────
log_step "1/3 — Enabling Inspector v2..."

EXISTING_STATUS=$(aws inspector2 batch-get-account-status $R \
  --account-ids "${AWS_ACCOUNT_ID}" \
  --query 'accounts[0].state.status' \
  --output text 2>/dev/null || echo "NOT_FOUND")

if [ "$EXISTING_STATUS" = "ENABLED" ]; then
  log_warn "Inspector v2 already enabled for this account."
else
  aws inspector2 enable $R \
    --account-ids "${AWS_ACCOUNT_ID}" \
    --resource-types EC2 ECR
  log_success "Inspector v2 enabled."
  log_info "  Scanning: EC2 instances + ECR container images"
  log_info "  Free trial: 30 days"
  log_info "  EC2 scan  : OS vulnerabilities, CVEs, missing patches"
  log_info "  ECR scan  : container image vulnerabilities on push"
fi

# ── 2. CloudWatch alarm for critical findings ─
log_step "2/3 — Creating alarm for CRITICAL findings..."

SNS_ARN=$(aws sns list-topics $R \
  --query "Topics[?contains(TopicArn,'${PROJECT_NAME}-alerts')].TopicArn | [0]" \
  --output text 2>/dev/null | grep -v "None" || echo "")

if [ -z "$SNS_ARN" ]; then
  log_warn "SNS topic not found — creating it."
  SNS_ARN=$(aws sns create-topic $R \
    --name "${PROJECT_NAME}-alerts" \
    --query 'TopicArn' --output text)
fi
log_info "Using SNS topic: ${SNS_ARN}"

EXISTING_ALARM=$(aws cloudwatch describe-alarms $R \
  --alarm-names "${INSPECTOR_ALARM_NAME}" \
  --query 'MetricAlarms[0].AlarmName' --output text 2>/dev/null | \
  grep -v "None" || echo "")

if [ -n "$EXISTING_ALARM" ]; then
  log_warn "Alarm already exists: ${INSPECTOR_ALARM_NAME}"
else
  aws cloudwatch put-metric-alarm $R \
    --alarm-name "${INSPECTOR_ALARM_NAME}" \
    --alarm-description "Inspector v2 CRITICAL or HIGH finding detected" \
    --namespace AWS/Inspector2 \
    --metric-name TotalMatchedFindings \
    --dimensions \
      Name=AccountId,Value="${AWS_ACCOUNT_ID}" \
      Name=Severity,Value=CRITICAL \
    --statistic Sum \
    --period 300 \
    --threshold 1 \
    --comparison-operator GreaterThanOrEqualToThreshold \
    --evaluation-periods 1 \
    --alarm-actions "${SNS_ARN}" \
    --treat-missing-data notBreaching
  log_success "Alarm created: ${INSPECTOR_ALARM_NAME}"
  log_info "  Triggers on : CRITICAL finding detected"
  log_info "  Window      : 5 minutes"
  log_info "  Action      : SNS → ${PROJECT_NAME}-alerts"
fi

# ── 3. EventBridge rule → SNS ─────────────────
log_step "3/3 — Creating EventBridge rule for real-time finding alerts..."

RULE_NAME="${PROJECT_NAME}-inspector-findings"

EXISTING_RULE=$(aws events describe-rule $R \
  --name "${RULE_NAME}" \
  --query 'Name' --output text 2>/dev/null || echo "NOT_FOUND")

if [ "$EXISTING_RULE" != "NOT_FOUND" ]; then
  log_warn "EventBridge rule already exists: ${RULE_NAME}"
else
  EVENT_PATTERN=$(cat "${INSP_DIR}/finding-rule.json")

  aws events put-rule $R \
    --name "${RULE_NAME}" \
    --event-pattern "${EVENT_PATTERN}" \
    --state ENABLED \
    --description "Routes Inspector CRITICAL and HIGH findings to SNS"
  log_success "EventBridge rule created: ${RULE_NAME}"
  log_info "  Pattern : Inspector2 findings — CRITICAL or HIGH"

  aws sns add-permission $R \
    --topic-arn "${SNS_ARN}" \
    --label "EventBridgeInspector" \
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
echo -e "${BOLD}║  05 — Inspector setup completed          ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_success "Inspector v2 : ENABLED (EC2 + ECR)"
log_success "Alarm        : ${INSPECTOR_ALARM_NAME}"
log_success "EventBridge  : ${RULE_NAME}"
echo ""
echo -e "${CYAN}${BOLD}── How to verify in the AWS Console ────────────────${NC}"
echo ""
echo -e "  ${BOLD}1. Inspector dashboard${NC}"
echo -e "     Inspector → Dashboard"
echo -e "     ${YELLOW}→ Account status: Enabled · Resources scanned: EC2 + ECR${NC}"
echo -e "     ${YELLOW}→ Finding counts by severity (may be 0 initially — scan takes time)${NC}"
echo ""
echo -e "  ${BOLD}2. Findings${NC}"
echo -e "     Inspector → Findings → All findings"
echo -e "     ${YELLOW}→ Filter by Severity: CRITICAL to see most urgent issues${NC}"
echo -e "     ${YELLOW}→ Each finding shows: CVE ID, affected package, fix available${NC}"
echo ""
echo -e "  ${BOLD}3. Coverage${NC}"
echo -e "     Inspector → Coverage"
echo -e "     ${YELLOW}→ Shows which EC2 instances and ECR repos are being scanned${NC}"
echo -e "     ${YELLOW}→ EC2 instances need SSM agent to be scannable${NC}"
echo -e "     ${YELLOW}→ Our instance profile from step 01 already includes SSM${NC}"
echo ""
echo -e "  ${BOLD}4. CloudWatch alarm${NC}"
echo -e "     CloudWatch → Alarms → '${INSPECTOR_ALARM_NAME}'"
echo -e "     ${YELLOW}→ State: OK · triggers on TotalMatchedFindings >= 1${NC}"
echo ""
echo -e "  ${BOLD}5. EventBridge rule${NC}"
echo -e "     EventBridge → Rules → '${RULE_NAME}'"
echo -e "     ${YELLOW}→ State: Enabled · Target: SNS${NC}"
echo ""
echo -e "  ${BOLD}Key difference from GuardDuty (exam tip)${NC}"
echo -e "     ${YELLOW}→ GuardDuty  : detects active threats and anomalous behaviour${NC}"
echo -e "     ${YELLOW}→ Inspector  : finds known vulnerabilities in your resources${NC}"
echo -e "     ${YELLOW}→ Both are complementary — you need both${NC}"
echo ""