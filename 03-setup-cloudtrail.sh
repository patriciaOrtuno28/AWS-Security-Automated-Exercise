#!/bin/bash
set -e

# ─────────────────────────────────────────────
#  03-setup-cloudtrail.sh
#  Configura auditoria completa de la cuenta:
#    1. S3 bucket cifrado para almacenar logs
#    2. CloudTrail trail multi-region
#    3. CloudWatch Logs integration
#    4. Metric filter + alarma si se borra el trail
#
#  JSON templates en: cloudtrail/
#  Los placeholders se sustituyen en runtime y
#  se restauran por 99-cleanup.sh
#
#  Uso:
#    chmod +x 03-setup-cloudtrail.sh
#    ./03-setup-cloudtrail.sh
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

# Helper: substitute placeholders in a JSON template and return the result
# Usage: render_template <file> KEY1 VAL1 KEY2 VAL2 ...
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
CT_DIR="${SCRIPT_DIR}/cloudtrail"

[ ! -f "$CONF_FILE" ] && log_error "config.env not found"
[ ! -d "$CT_DIR"    ] && log_error "cloudtrail/ directory not found at: ${CT_DIR}"

source "$CONF_FILE"
R="--region ${AWS_REGION}"

# Verify all template files exist
for f in bucket-policy.json cloudtrail-trust-policy.json cloudtrail-cw-policy.json bucket-encryption.json; do
  [ ! -f "${CT_DIR}/${f}" ] && log_error "Missing template: cloudtrail/${f}"
done

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║      03 — CloudTrail setup               ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""

AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
BUCKET_NAME="${TRAIL_BUCKET:-security-exercise-trail-${AWS_ACCOUNT_ID}}"
LOG_GROUP_NAME="${TRAIL_LOG_GROUP}"

log_info "Trail name  : ${TRAIL_NAME}"
log_info "S3 bucket   : ${BUCKET_NAME}"
log_info "Log group   : ${LOG_GROUP_NAME}"
log_info "Alarm       : ${TRAIL_ALARM_NAME}"
log_info "Region      : ${AWS_REGION}"

# ── 1. S3 bucket ──────────────────────────────
log_step "1/4 — Creating S3 bucket for trail logs..."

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

  aws s3api put-bucket-versioning \
    --bucket "${BUCKET_NAME}" \
    --versioning-configuration Status=Enabled
  log_info "  Versioning: enabled."

  aws s3api put-public-access-block \
    --bucket "${BUCKET_NAME}" \
    --public-access-block-configuration \
      BlockPublicAcls=true,IgnorePublicAcls=true,\
BlockPublicPolicy=true,RestrictPublicBuckets=true
  log_info "  Public access: blocked."

  ENCRYPTION_DOC=$(cat "${CT_DIR}/bucket-encryption.json")
  aws s3api put-bucket-encryption \
    --bucket "${BUCKET_NAME}" \
    --server-side-encryption-configuration "${ENCRYPTION_DOC}"
  log_info "  Encryption: AES256 enabled."

  BUCKET_POLICY=$(render_template \
    "${CT_DIR}/bucket-policy.json" \
    BUCKET_NAME "${BUCKET_NAME}" \
    AWS_ACCOUNT_ID "${AWS_ACCOUNT_ID}")
  aws s3api put-bucket-policy \
    --bucket "${BUCKET_NAME}" \
    --policy "${BUCKET_POLICY}"
  log_info "  Bucket policy: CloudTrail write access granted."
fi

# ── 2. CloudWatch log group ───────────────────
log_step "2/4 — Creating CloudWatch log group..."

aws logs create-log-group $R \
  --log-group-name "$LOG_GROUP_NAME" 2>/dev/null && \
  log_success "Log group created: ${LOG_GROUP_NAME}" || \
  log_warn "Log group already exists."

aws logs put-retention-policy $R \
  --log-group-name "$LOG_GROUP_NAME" \
  --retention-in-days 30 2>/dev/null || true
log_info "  Retention: 30 days."

CW_ROLE_NAME="${PROJECT_NAME}-cloudtrail-cw-role"
EXISTING_CW_ROLE=$(aws iam get-role \
  --role-name "${CW_ROLE_NAME}" \
  --query 'Role.RoleName' --output text 2>/dev/null || echo "NOT_FOUND")

if [ "$EXISTING_CW_ROLE" = "NOT_FOUND" ]; then
  TRUST_DOC=$(cat "${CT_DIR}/cloudtrail-trust-policy.json")
  aws iam create-role \
    --role-name "${CW_ROLE_NAME}" \
    --assume-role-policy-document "${TRUST_DOC}" \
    --output table

  LOG_GROUP_ARN=$(aws logs describe-log-groups $R \
    --log-group-name-prefix "$LOG_GROUP_NAME" \
    --query 'logGroups[0].arn' --output text)

  CW_POLICY_DOC=$(render_template \
    "${CT_DIR}/cloudtrail-cw-policy.json" \
    LOG_GROUP_ARN "${LOG_GROUP_ARN}")
  aws iam put-role-policy \
    --role-name "${CW_ROLE_NAME}" \
    --policy-name "cloudtrail-to-cloudwatch" \
    --policy-document "${CW_POLICY_DOC}"

  log_success "CloudTrail → CloudWatch IAM role created."
  log_info "  Waiting 10s for IAM propagation..."
  sleep 10
else
  log_warn "CloudTrail CW role already exists."
fi

CW_ROLE_ARN=$(aws iam get-role \
  --role-name "${CW_ROLE_NAME}" \
  --query 'Role.Arn' --output text)

LOG_GROUP_ARN=$(aws logs describe-log-groups $R \
  --log-group-name-prefix "$LOG_GROUP_NAME" \
  --query 'logGroups[0].arn' --output text)

# ── 3. CloudTrail trail ───────────────────────
log_step "3/4 — Creating CloudTrail trail..."

EXISTING_TRAIL=$(aws cloudtrail get-trail $R \
  --name "${TRAIL_NAME}" \
  --query 'Trail.TrailARN' --output text 2>/dev/null || echo "NOT_FOUND")

if [ "$EXISTING_TRAIL" != "NOT_FOUND" ]; then
  log_warn "Trail already exists: ${EXISTING_TRAIL}"
else
  TRAIL_ARN=$(aws cloudtrail create-trail $R \
    --name "${TRAIL_NAME}" \
    --s3-bucket-name "${BUCKET_NAME}" \
    --include-global-service-events \
    --is-multi-region-trail \
    --enable-log-file-validation \
    --cloud-watch-logs-log-group-arn "${LOG_GROUP_ARN}" \
    --cloud-watch-logs-role-arn "${CW_ROLE_ARN}" \
    --query 'TrailARN' --output text)
  log_success "Trail created: ${TRAIL_ARN}"
  log_info "  Multi-region          : yes"
  log_info "  Global service events : yes (IAM, STS, Route53)"
  log_info "  Log file validation   : yes (tamper detection)"
  log_info "  CloudWatch Logs       : yes"

  aws cloudtrail start-logging $R --name "${TRAIL_NAME}"
  log_success "Trail logging started."
fi

# ── 4. Metric filter + alarm ──────────────────
log_step "4/4 — Creating DeleteTrail alarm..."

FILTER_NAME="${TRAIL_NAME}-delete-filter"

EXISTING_FILTER=$(aws logs describe-metric-filters $R \
  --log-group-name "$LOG_GROUP_NAME" \
  --filter-name-prefix "${FILTER_NAME}" \
  --query 'metricFilters[0].filterName' --output text 2>/dev/null | \
  grep -v "None" || echo "")

if [ -n "$EXISTING_FILTER" ]; then
  log_warn "Metric filter already exists."
else
  aws logs put-metric-filter $R \
    --log-group-name "$LOG_GROUP_NAME" \
    --filter-name "${FILTER_NAME}" \
    --filter-pattern '{ ($.eventName = "DeleteTrail") }' \
    --metric-transformations \
      metricName=DeleteTrailCount,metricNamespace=SecurityExercise,metricValue=1
  log_success "Metric filter created: fires on DeleteTrail event."
fi

SNS_TOPIC_NAME="${PROJECT_NAME}-alerts"
SNS_ARN=$(aws sns create-topic $R \
  --name "${SNS_TOPIC_NAME}" \
  --query 'TopicArn' --output text)
log_success "SNS topic ready: ${SNS_ARN}"

EXISTING_ALARM=$(aws cloudwatch describe-alarms $R \
  --alarm-names "${TRAIL_ALARM_NAME}" \
  --query 'MetricAlarms[0].AlarmName' --output text 2>/dev/null | \
  grep -v "None" || echo "")

if [ -n "$EXISTING_ALARM" ]; then
  log_warn "Alarm already exists: ${TRAIL_ALARM_NAME}"
else
  aws cloudwatch put-metric-alarm $R \
    --alarm-name "${TRAIL_ALARM_NAME}" \
    --alarm-description "Fires if CloudTrail trail is deleted" \
    --metric-name DeleteTrailCount \
    --namespace SecurityExercise \
    --statistic Sum \
    --period 300 \
    --threshold 1 \
    --comparison-operator GreaterThanOrEqualToThreshold \
    --evaluation-periods 1 \
    --alarm-actions "${SNS_ARN}" \
    --treat-missing-data notBreaching
  log_success "Alarm created: triggers if DeleteTrail is called."
  log_info "  Threshold : >= 1 call in 5 minutes"
  log_info "  Action    : SNS → ${SNS_TOPIC_NAME}"
fi

# ── Summary ───────────────────────────────────
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║  03 — CloudTrail setup completed         ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_success "S3 bucket   : ${BUCKET_NAME}"
log_success "Trail       : ${TRAIL_NAME} (multi-region)"
log_success "Log group   : ${LOG_GROUP_NAME} (30-day retention)"
log_success "Alarm       : ${TRAIL_ALARM_NAME} (DeleteTrail detection)"
log_success "SNS topic   : ${SNS_TOPIC_NAME}"
echo ""
echo -e "${CYAN}${BOLD}── How to verify in the AWS Console ────────────────${NC}"
echo ""
echo -e "  ${BOLD}1. CloudTrail trail${NC}"
echo -e "     CloudTrail → Trails → '${TRAIL_NAME}'"
echo -e "     ${YELLOW}→ Status: Logging · Multi-region: Yes · Log validation: Enabled${NC}"
echo ""
echo -e "  ${BOLD}2. S3 bucket${NC}"
echo -e "     S3 → Buckets → '${BUCKET_NAME}'"
echo -e "     ${YELLOW}→ Versioning: Enabled · Encryption: AES256 · Public access: Blocked${NC}"
echo -e "     ${YELLOW}→ After a few minutes: AWSLogs/ folder appears with events${NC}"
echo ""
echo -e "  ${BOLD}3. CloudWatch log group${NC}"
echo -e "     CloudWatch → Log groups → '${LOG_GROUP_NAME}'"
echo -e "     ${YELLOW}→ Retention: 30 days · Events appear within ~15 min${NC}"
echo ""
echo -e "  ${BOLD}4. Alarm${NC}"
echo -e "     CloudWatch → Alarms → '${TRAIL_ALARM_NAME}'"
echo -e "     ${YELLOW}→ State: OK · Metric: DeleteTrailCount · Threshold: >= 1${NC}"
echo ""
echo -e "  ${BOLD}5. Event history (immediate)${NC}"
echo -e "     CloudTrail → Event history"
echo -e "     ${YELLOW}→ Filter: Event name = CreateTrail to see this script recorded${NC}"
echo ""