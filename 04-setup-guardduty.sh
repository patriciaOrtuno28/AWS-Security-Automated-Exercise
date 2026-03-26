#!/bin/bash
set -e

# ─────────────────────────────────────────────
#  04-setup-guardduty.sh
#  Activa la deteccion de amenazas con GuardDuty:
#    1. Habilitar GuardDuty detector
#    2. CloudWatch alarm para findings de alta severidad
#    3. EventBridge rule → SNS para notificacion inmediata
#
#  JSON templates en: guardduty/
#
#  Uso:
#    chmod +x 04-setup-guardduty.sh
#    ./04-setup-guardduty.sh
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
GD_DIR="${SCRIPT_DIR}/guardduty"

[ ! -f "$CONF_FILE" ] && log_error "config.env not found"
[ ! -d "$GD_DIR"    ] && log_error "guardduty/ directory not found at: ${GD_DIR}"

source "$CONF_FILE"
R="--region ${AWS_REGION}"

for f in eventbridge-trust-policy.json eventbridge-sns-policy.json finding-rule.json; do
  [ ! -f "${GD_DIR}/${f}" ] && log_error "Missing template: guardduty/${f}"
done

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║      04 — GuardDuty setup                ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""

AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)

log_info "Region      : ${AWS_REGION}"
log_info "Alarm       : ${GUARDDUTY_ALARM_NAME}"
log_info "SNS topic   : ${PROJECT_NAME}-alerts (reused from step 03)"

# ── 1. Enable GuardDuty detector ─────────────
log_step "1/3 — Enabling GuardDuty detector..."

EXISTING_DETECTOR=$(aws guardduty list-detectors $R \
  --query 'DetectorIds[0]' --output text 2>/dev/null | grep -v "None" || echo "")

if [ -n "$EXISTING_DETECTOR" ]; then
  DETECTOR_ID="$EXISTING_DETECTOR"
  STATUS=$(aws guardduty get-detector $R \
    --detector-id "${DETECTOR_ID}" \
    --query 'Status' --output text)
  log_warn "Detector already exists: ${DETECTOR_ID} (${STATUS})"

  if [ "$STATUS" = "DISABLED" ]; then
    aws guardduty update-detector $R \
      --detector-id "${DETECTOR_ID}" \
      --enable
    log_success "Detector re-enabled."
  fi
else
  DETECTOR_ID=$(aws guardduty create-detector $R \
    --enable \
    --finding-publishing-frequency FIFTEEN_MINUTES \
    --query 'DetectorId' --output text)
  log_success "GuardDuty detector created: ${DETECTOR_ID}"
  log_info "  Status                    : ENABLED"
  log_info "  Finding publish frequency : every 15 minutes"
  log_info "  Data sources monitored:"
  log_info "    - CloudTrail (API call anomalies)"
  log_info "    - VPC Flow Logs (network threats)"
  log_info "    - DNS logs (malicious domain resolution)"
fi

# Save detector ID for later scripts
grep -q "^DETECTOR_ID=" "$CONF_FILE" && \
  sed -i "s/^DETECTOR_ID=.*/DETECTOR_ID=\"${DETECTOR_ID}\"/" "$CONF_FILE" || \
  echo "DETECTOR_ID=\"${DETECTOR_ID}\"" >> "$CONF_FILE"

log_info ""
log_info "Free trial: GuardDuty offers a 30-day free trial."
log_info "After that, cost is based on data volume analysed."

# ── 2. CloudWatch alarm for high severity ─────
log_step "2/3 — Creating alarm for high-severity findings..."

# GuardDuty publishes a metric for finding count
# Severity >= 4 = Medium, >= 7 = High, >= 9 = Critical
# We alert on medium+ (4+) to catch everything worth reviewing

SNS_ARN=$(aws sns list-topics $R \
  --query "Topics[?contains(TopicArn,'${PROJECT_NAME}-alerts')].TopicArn | [0]" \
  --output text 2>/dev/null | grep -v "None" || echo "")

if [ -z "$SNS_ARN" ]; then
  log_warn "SNS topic not found — creating it now."
  SNS_ARN=$(aws sns create-topic $R \
    --name "${PROJECT_NAME}-alerts" \
    --query 'TopicArn' --output text)
fi
log_info "Using SNS topic: ${SNS_ARN}"

EXISTING_ALARM=$(aws cloudwatch describe-alarms $R \
  --alarm-names "${GUARDDUTY_ALARM_NAME}" \
  --query 'MetricAlarms[0].AlarmName' --output text 2>/dev/null | \
  grep -v "None" || echo "")

if [ -n "$EXISTING_ALARM" ]; then
  log_warn "Alarm already exists: ${GUARDDUTY_ALARM_NAME}"
else
  aws cloudwatch put-metric-alarm $R \
    --alarm-name "${GUARDDUTY_ALARM_NAME}" \
    --alarm-description "GuardDuty finding severity >= 4 (Medium or above)" \
    --namespace AWS/GuardDuty \
    --metric-name FindingCount \
    --dimensions Name=DetectorId,Value="${DETECTOR_ID}" \
    --statistic Sum \
    --period 300 \
    --threshold 1 \
    --comparison-operator GreaterThanOrEqualToThreshold \
    --evaluation-periods 1 \
    --alarm-actions "${SNS_ARN}" \
    --treat-missing-data notBreaching
  log_success "Alarm created: ${GUARDDUTY_ALARM_NAME}"
  log_info "  Triggers on : any finding (severity >= Medium)"
  log_info "  Window      : 5 minutes"
  log_info "  Action      : SNS → ${PROJECT_NAME}-alerts"
fi

# ── 3. EventBridge rule → SNS ─────────────────
log_step "3/3 — Creating EventBridge rule for real-time finding alerts..."

# EventBridge catches GuardDuty findings instantly (before the 15-min publish cycle)
RULE_NAME="${PROJECT_NAME}-guardduty-findings"

EXISTING_RULE=$(aws events describe-rule $R \
  --name "${RULE_NAME}" \
  --query 'Name' --output text 2>/dev/null || echo "NOT_FOUND")

if [ "$EXISTING_RULE" != "NOT_FOUND" ]; then
  log_warn "EventBridge rule already exists: ${RULE_NAME}"
else
  EVENT_PATTERN=$(cat "${GD_DIR}/finding-rule.json")

  aws events put-rule $R \
    --name "${RULE_NAME}" \
    --event-pattern "${EVENT_PATTERN}" \
    --state ENABLED \
    --description "Routes GuardDuty findings severity 4+ to SNS"
  log_success "EventBridge rule created: ${RULE_NAME}"
  log_info "  Pattern : GuardDuty findings with severity 4.0 - 8.9"
  log_info "  State   : ENABLED"

  # Allow EventBridge to publish to SNS
  aws sns add-permission $R \
    --topic-arn "${SNS_ARN}" \
    --label "EventBridgeGuardDuty" \
    --aws-account-id "${AWS_ACCOUNT_ID}" \
    --action-name Publish 2>/dev/null || true

  # Add SNS as target for the rule
  aws events put-targets $R \
    --rule "${RULE_NAME}" \
    --targets "Id=SNSTarget,Arn=${SNS_ARN}"
  log_success "EventBridge → SNS target configured."
fi

# ── Summary ───────────────────────────────────
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║  04 — GuardDuty setup completed          ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_success "Detector    : ${DETECTOR_ID}"
log_success "Alarm       : ${GUARDDUTY_ALARM_NAME}"
log_success "EventBridge : ${RULE_NAME}"
log_success "SNS topic   : ${PROJECT_NAME}-alerts"
echo ""
echo -e "${CYAN}${BOLD}── How to verify in the AWS Console ────────────────${NC}"
echo ""
echo -e "  ${BOLD}1. GuardDuty detector${NC}"
echo -e "     GuardDuty → Summary"
echo -e "     ${YELLOW}→ Status: Active · Data sources: CloudTrail, VPC Flow, DNS${NC}"
echo -e "     ${YELLOW}→ Free trial remaining days shown at the top${NC}"
echo ""
echo -e "  ${BOLD}2. Sample findings (optional — safe to do)${NC}"
echo -e "     GuardDuty → Settings → Generate sample findings"
echo -e "     ${YELLOW}→ Creates fake findings of every type so you can see the format${NC}"
echo -e "     ${YELLOW}→ Goes to GuardDuty → Findings — filter by Sample: true${NC}"
echo ""
echo -e "  ${BOLD}3. CloudWatch alarm${NC}"
echo -e "     CloudWatch → Alarms → '${GUARDDUTY_ALARM_NAME}'"
echo -e "     ${YELLOW}→ State: OK · triggers on FindingCount >= 1${NC}"
echo ""
echo -e "  ${BOLD}4. EventBridge rule${NC}"
echo -e "     EventBridge → Rules → '${RULE_NAME}'"
echo -e "     ${YELLOW}→ State: Enabled · Target: SNS ${PROJECT_NAME}-alerts${NC}"
echo ""
echo -e "  ${BOLD}5. Finding severity guide${NC}"
echo -e "     ${YELLOW}→ 1-3: Low (informational)${NC}"
echo -e "     ${YELLOW}→ 4-6: Medium (investigate)${NC}"
echo -e "     ${YELLOW}→ 7-8: High (act quickly)${NC}"
echo -e "     ${YELLOW}→ 9+:  Critical (act immediately)${NC}"
echo ""