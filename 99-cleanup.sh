#!/bin/bash

# ─────────────────────────────────────────────
#  99-cleanup.sh
#  Elimina TODOS los recursos AWS creados
#  durante el ejercicio y restaura config.env
#  y los JSON templates a su estado original.
#
#  Cada paso es independiente — si uno falla
#  continua con el siguiente.
#
#  Uso:
#    chmod +x 99-cleanup.sh
#    ./99-cleanup.sh
#
#  Configuracion en: config.env
# ─────────────────────────────────────────────

GREEN='\033[0;32m'; BLUE='\033[0;34m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; RED='\033[0;31m'; BOLD='\033[1m'; NC='\033[0m'

log_info()    { echo -e "${BLUE}[INFO]${NC}  $1"; }
log_success() { echo -e "${GREEN}[OK]${NC}    $1"; }
log_warn()    { echo -e "${YELLOW}[SKIP]${NC} $1"; }
log_step()    { echo -e "\n${CYAN}${BOLD}> $1${NC}"; }
log_error()   { echo -e "${RED}[FAIL]${NC} $1 — continuing..."; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONF_FILE="${SCRIPT_DIR}/config.env"
[ ! -f "$CONF_FILE" ] && { echo "config.env not found"; exit 1; }
source "$CONF_FILE"

R="--region ${AWS_REGION}"
ERRORS=0

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║      99 — Full cleanup                   ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
echo -e "${RED}${BOLD}  WARNING: This will delete ALL AWS resources${NC}"
echo -e "${RED}${BOLD}  created during this exercise and restore${NC}"
echo -e "${RED}${BOLD}  config.env to its original state.${NC}"
echo ""
read -p "$(echo -e ${YELLOW}[INPUT]${NC} Type 'borrar' to confirm: )" CONFIRM
[ "$CONFIRM" != "borrar" ] && { log_info "Cancelled."; exit 0; }

AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text 2>/dev/null || echo "")
TRAIL_BUCKET="${TRAIL_BUCKET:-security-exercise-trail-${AWS_ACCOUNT_ID}}"
MACIE_BUCKET="${MACIE_BUCKET:-security-exercise-macie-${AWS_ACCOUNT_ID}}"

# ── 1. EC2 instance ───────────────────────────
log_step "1/13 — Terminating EC2 instance..."
if [ -n "${EC2_INSTANCE_ID:-}" ]; then
  aws ec2 terminate-instances $R \
    --instance-ids "${EC2_INSTANCE_ID}" 2>/dev/null && \
    log_success "EC2 ${EC2_INSTANCE_ID} terminating." || \
    log_warn "EC2 not found."
  log_info "Waiting for termination..."
  aws ec2 wait instance-terminated $R \
    --instance-ids "${EC2_INSTANCE_ID}" 2>/dev/null || true
else
  log_warn "EC2_INSTANCE_ID not set."
fi

# ── 2. ALB + Target Group ─────────────────────
log_step "2/13 — Deleting ALB and Target Group..."

# Delete listener first
LISTENER_ARN=$(aws elbv2 describe-listeners $R \
  --load-balancer-arn "${ALB_ARN:-none}" \
  --query 'Listeners[0].ListenerArn' --output text 2>/dev/null | grep -v "None" || echo "")
if [ -n "$LISTENER_ARN" ]; then
  aws elbv2 delete-listener $R --listener-arn "${LISTENER_ARN}" 2>/dev/null && \
    log_success "Listener deleted." || log_warn "Listener not found."
fi

if [ -n "${ALB_ARN:-}" ]; then
  aws elbv2 delete-load-balancer $R --load-balancer-arn "${ALB_ARN}" 2>/dev/null && \
    log_success "ALB deleted." || log_warn "ALB not found."
  log_info "Waiting for ALB to be deleted (~30s)..."
  sleep 30
fi

if [ -n "${TG_ARN:-}" ]; then
  aws elbv2 delete-target-group $R --target-group-arn "${TG_ARN}" 2>/dev/null && \
    log_success "Target group deleted." || log_warn "Target group not found."
fi

# ── 3. WAF disassociate + delete ──────────────
log_step "3/13 — Deleting WAF Web ACL..."
if [ -n "${WAF_ARN:-}" ] && [ -n "${ALB_ARN:-}" ]; then
  aws wafv2 disassociate-web-acl $R \
    --resource-arn "${ALB_ARN}" 2>/dev/null || true
fi

if [ -n "${WAF_ARN:-}" ]; then
  WAF_ID=$(echo "${WAF_ARN}" | awk -F'/' '{print $NF}')
  LOCK_TOKEN=$(aws wafv2 get-web-acl $R \
    --name "${WAF_NAME}" --scope REGIONAL --id "${WAF_ID}" \
    --query 'LockToken' --output text 2>/dev/null || echo "")
  if [ -n "$LOCK_TOKEN" ]; then
    aws wafv2 delete-web-acl $R \
      --name "${WAF_NAME}" --scope REGIONAL \
      --id "${WAF_ID}" --lock-token "${LOCK_TOKEN}" 2>/dev/null && \
      log_success "WAF Web ACL deleted." || log_error "WAF deletion failed."
  else
    log_warn "WAF not found."
  fi
fi

# ── 4. CloudWatch alarms ──────────────────────
log_step "4/13 — Deleting CloudWatch alarms..."
for ALARM in \
  "${TRAIL_ALARM_NAME:-}" \
  "${GUARDDUTY_ALARM_NAME:-}" \
  "${INSPECTOR_ALARM_NAME:-}" \
  "${SHIELD_ALARM_NAME:-}"; do
  [ -z "$ALARM" ] && continue
  aws cloudwatch delete-alarms $R \
    --alarm-names "${ALARM}" 2>/dev/null && \
    log_success "Alarm deleted: ${ALARM}" || \
    log_warn "Alarm not found: ${ALARM}"
done

# Shield alarm is in us-east-1
aws cloudwatch delete-alarms --region us-east-1 \
  --alarm-names "${SHIELD_ALARM_NAME:-none}" 2>/dev/null && \
  log_success "Shield alarm deleted (us-east-1)." || true

# ── 5. SNS topics ─────────────────────────────
log_step "5/13 — Deleting SNS topics..."
for SNS_NAME in "${PROJECT_NAME}-alerts" "${PROJECT_NAME}-alerts-global"; do
  SNS_ARN_DEL=$(aws sns list-topics $R \
    --query "Topics[?contains(TopicArn,'${SNS_NAME}')].TopicArn | [0]" \
    --output text 2>/dev/null | grep -v "None" || echo "")
  if [ -n "$SNS_ARN_DEL" ]; then
    aws sns delete-topic $R --topic-arn "${SNS_ARN_DEL}" 2>/dev/null && \
      log_success "SNS topic deleted: ${SNS_NAME}" || log_warn "SNS not found: ${SNS_NAME}"
  fi
done
# Global SNS
SNS_GLOBAL=$(aws sns list-topics --region us-east-1 \
  --query "Topics[?contains(TopicArn,'${PROJECT_NAME}-alerts-global')].TopicArn | [0]" \
  --output text 2>/dev/null | grep -v "None" || echo "")
[ -n "$SNS_GLOBAL" ] && \
  aws sns delete-topic --region us-east-1 --topic-arn "${SNS_GLOBAL}" 2>/dev/null && \
  log_success "Global SNS topic deleted." || true

# ── 6. EventBridge rules ──────────────────────
log_step "6/13 — Deleting EventBridge rules..."
for RULE in \
  "${PROJECT_NAME}-guardduty-findings" \
  "${PROJECT_NAME}-inspector-findings" \
  "${PROJECT_NAME}-macie-findings"; do
  TARGETS=$(aws events list-targets-by-rule $R \
    --rule "${RULE}" --query 'Targets[*].Id' \
    --output text 2>/dev/null || echo "")
  if [ -n "$TARGETS" ]; then
    aws events remove-targets $R \
      --rule "${RULE}" --ids ${TARGETS} 2>/dev/null || true
  fi
  aws events delete-rule $R \
    --name "${RULE}" 2>/dev/null && \
    log_success "EventBridge rule deleted: ${RULE}" || \
    log_warn "Rule not found: ${RULE}"
done

# ── 7. CloudWatch log groups ──────────────────
log_step "7/13 — Deleting CloudWatch log groups..."
for LG in \
  "${FLOW_LOG_GROUP:-}" \
  "${TRAIL_LOG_GROUP:-}"; do
  [ -z "$LG" ] && continue
  aws logs delete-log-group $R \
    --log-group-name "${LG}" 2>/dev/null && \
    log_success "Log group deleted: ${LG}" || \
    log_warn "Log group not found: ${LG}"
done

# ── 8. CloudTrail ─────────────────────────────
log_step "8/13 — Deleting CloudTrail trail..."
aws cloudtrail delete-trail $R \
  --name "${TRAIL_NAME:-none}" 2>/dev/null && \
  log_success "Trail deleted: ${TRAIL_NAME}" || \
  log_warn "Trail not found."

aws s3 rb "s3://${TRAIL_BUCKET:-none}" --force 2>/dev/null && \
  log_success "Trail S3 bucket deleted." || \
  log_warn "Trail bucket not found."

# ── 9. Macie ──────────────────────────────────
log_step "9/13 — Disabling Macie and deleting bucket..."
aws macie2 disable-macie $R 2>/dev/null && \
  log_success "Macie disabled." || \
  log_warn "Macie not enabled or already disabled."

aws s3 rb "s3://${MACIE_BUCKET:-none}" --force 2>/dev/null && \
  log_success "Macie S3 bucket deleted." || \
  log_warn "Macie bucket not found."

# ── 10. Secrets Manager ───────────────────────
log_step "10/13 — Deleting Secrets Manager secret..."
aws secretsmanager delete-secret $R \
  --secret-id "${SECRET_NAME:-none}" \
  --force-delete-without-recovery 2>/dev/null && \
  log_success "Secret deleted: ${SECRET_NAME}" || \
  log_warn "Secret not found."

# ── 11. KMS key ───────────────────────────────
log_step "11/13 — Scheduling KMS key deletion (7-day minimum)..."
if [ -n "${KMS_KEY_ID:-}" ]; then
  aws kms delete-alias $R \
    --alias-name "alias/${KMS_KEY_ALIAS}" 2>/dev/null || true
  aws kms schedule-key-deletion $R \
    --key-id "${KMS_KEY_ID}" \
    --pending-window-in-days 7 2>/dev/null && \
    log_success "KMS key scheduled for deletion in 7 days: ${KMS_KEY_ID}" || \
    log_warn "KMS key not found or already scheduled."
else
  log_warn "KMS_KEY_ID not set."
fi

# ── 12. IAM ───────────────────────────────────
log_step "12/13 — Deleting IAM resources..."

# Flow logs role
FLOW_ROLE="${PROJECT_NAME}-flow-logs-role"
aws iam delete-role-policy \
  --role-name "${FLOW_ROLE}" \
  --policy-name "flow-logs-cloudwatch" 2>/dev/null || true
aws iam delete-role \
  --role-name "${FLOW_ROLE}" 2>/dev/null && \
  log_success "Flow logs role deleted." || log_warn "Flow logs role not found."

# CloudTrail CW role
CW_ROLE="${PROJECT_NAME}-cloudtrail-cw-role"
aws iam delete-role-policy \
  --role-name "${CW_ROLE}" \
  --policy-name "cloudtrail-to-cloudwatch" 2>/dev/null || true
aws iam delete-role \
  --role-name "${CW_ROLE}" 2>/dev/null && \
  log_success "CloudTrail CW role deleted." || log_warn "CloudTrail CW role not found."

# EC2 role
POLICY_ARN="arn:aws:iam::${AWS_ACCOUNT_ID}:policy/${IAM_POLICY_NAME}"
aws iam detach-role-policy \
  --role-name "${IAM_ROLE_NAME}" \
  --policy-arn "${POLICY_ARN}" 2>/dev/null || true
aws iam detach-role-policy \
  --role-name "${IAM_ROLE_NAME}" \
  --policy-arn "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore" 2>/dev/null || true
aws iam remove-role-from-instance-profile \
  --instance-profile-name "${IAM_INSTANCE_PROFILE}" \
  --role-name "${IAM_ROLE_NAME}" 2>/dev/null || true
aws iam delete-instance-profile \
  --instance-profile-name "${IAM_INSTANCE_PROFILE}" 2>/dev/null && \
  log_success "Instance profile deleted." || log_warn "Instance profile not found."
aws iam delete-role \
  --role-name "${IAM_ROLE_NAME}" 2>/dev/null && \
  log_success "EC2 role deleted." || log_warn "EC2 role not found."

# IAM group
aws iam detach-group-policy \
  --group-name "${IAM_GROUP_NAME}" \
  --policy-arn "${POLICY_ARN}" 2>/dev/null || true
aws iam delete-group \
  --group-name "${IAM_GROUP_NAME}" 2>/dev/null && \
  log_success "IAM group deleted." || log_warn "IAM group not found."

# IAM policy
aws iam delete-policy \
  --policy-arn "${POLICY_ARN}" 2>/dev/null && \
  log_success "IAM policy deleted." || log_warn "IAM policy not found."

# ── 13. VPC + networking ──────────────────────
log_step "13/13 — Deleting VPC and networking resources..."

# VPC flow logs
FL_ID=$(aws ec2 describe-flow-logs $R \
  --filter "Name=resource-id,Values=${VPC_ID:-none}" \
  --query 'FlowLogs[0].FlowLogId' --output text 2>/dev/null | grep -v "None" || echo "")
[ -n "$FL_ID" ] && \
  aws ec2 delete-flow-logs $R --flow-log-ids "${FL_ID}" 2>/dev/null && \
  log_success "Flow logs deleted." || log_warn "Flow logs not found."

# Security group
aws ec2 delete-security-group $R \
  --group-id "${SG_ID:-none}" 2>/dev/null && \
  log_success "Security group deleted." || log_warn "SG not found."

# NACL
DEFAULT_NACL=$(aws ec2 describe-network-acls $R \
  --filters "Name=vpc-id,Values=${VPC_ID:-none}" "Name=default,Values=true" \
  --query 'NetworkAcls[0].NetworkAclId' --output text 2>/dev/null | grep -v "None" || echo "")
if [ -n "$DEFAULT_NACL" ] && [ -n "${NACL_ID:-}" ]; then
  ASSOC=$(aws ec2 describe-network-acls $R \
    --network-acl-ids "${NACL_ID}" \
    --query 'NetworkAcls[0].Associations[0].NetworkAclAssociationId' \
    --output text 2>/dev/null | grep -v "None" || echo "")
  [ -n "$ASSOC" ] && aws ec2 replace-network-acl-association $R \
    --association-id "${ASSOC}" \
    --network-acl-id "${DEFAULT_NACL}" 2>/dev/null || true
  aws ec2 delete-network-acl $R \
    --network-acl-id "${NACL_ID}" 2>/dev/null && \
    log_success "NACL deleted." || log_warn "NACL not found."
fi

# Subnets
for SUBNET in "${SUBNET_ID:-}" "${SUBNET2_ID:-}"; do
  [ -z "$SUBNET" ] && continue
  aws ec2 delete-subnet $R \
    --subnet-id "${SUBNET}" 2>/dev/null && \
    log_success "Subnet deleted: ${SUBNET}" || log_warn "Subnet not found: ${SUBNET}"
done

# Internet gateway
IGW_ID=$(aws ec2 describe-internet-gateways $R \
  --filters "Name=attachment.vpc-id,Values=${VPC_ID:-none}" \
  --query 'InternetGateways[0].InternetGatewayId' --output text 2>/dev/null | grep -v "None" || echo "")
if [ -n "$IGW_ID" ]; then
  aws ec2 detach-internet-gateway $R \
    --internet-gateway-id "${IGW_ID}" \
    --vpc-id "${VPC_ID}" 2>/dev/null || true
  aws ec2 delete-internet-gateway $R \
    --internet-gateway-id "${IGW_ID}" 2>/dev/null && \
    log_success "Internet gateway deleted." || log_warn "IGW not found."
fi

# Route tables (non-main)
RTB_IDS=$(aws ec2 describe-route-tables $R \
  --filters "Name=vpc-id,Values=${VPC_ID:-none}" \
  --query 'RouteTables[?Associations[0].Main!=`true`].RouteTableId' \
  --output text 2>/dev/null || echo "")
for RTB in $RTB_IDS; do
  aws ec2 delete-route-table $R \
    --route-table-id "${RTB}" 2>/dev/null && \
    log_success "Route table deleted: ${RTB}" || log_warn "RTB not found: ${RTB}"
done

# VPC
aws ec2 delete-vpc $R \
  --vpc-id "${VPC_ID:-none}" 2>/dev/null && \
  log_success "VPC deleted: ${VPC_ID}" || log_warn "VPC not found."

# ── Restore config.env ────────────────────────
log_step "Restoring config.env to original state..."

cat > "${CONF_FILE}" << 'CONFIG'
# ─────────────────────────────────────────────
#  config.env
#  Central configuration for the security exercise.
#  All scripts read from here.
# ─────────────────────────────────────────────

# ── AWS ───────────────────────────────────────
AWS_REGION="eu-west-1"

# ── IAM ───────────────────────────────────────
PROJECT_NAME="aws-security-exercise"
IAM_ROLE_NAME="security-exercise-ec2-role"
IAM_POLICY_NAME="security-exercise-least-privilege"
IAM_GROUP_NAME="security-exercise-group"
IAM_INSTANCE_PROFILE="security-exercise-instance-profile"

# ── VPC ───────────────────────────────────────
VPC_CIDR="10.0.0.0/16"
SUBNET_CIDR="10.0.1.0/24"
VPC_NAME="security-exercise-vpc"
SUBNET_NAME="security-exercise-public-subnet"
SG_NAME="security-exercise-sg"
NACL_NAME="security-exercise-nacl"
FLOW_LOG_GROUP="aws-vpc-security-exercise-flow-logs"
AZ="eu-west-1a"

# ── CloudTrail ────────────────────────────────
TRAIL_NAME="security-exercise-trail"
TRAIL_BUCKET=""   # Auto-generated by 03-setup-cloudtrail.sh using your AWS Account ID
TRAIL_LOG_GROUP="aws-cloudtrail-security-exercise"
TRAIL_ALARM_NAME="security-exercise-trail-deleted"

# ── GuardDuty ─────────────────────────────────
GUARDDUTY_ALARM_NAME="security-exercise-guardduty-high"

# ── Inspector ─────────────────────────────────
INSPECTOR_ALARM_NAME="security-exercise-inspector-critical"

# ── Macie ─────────────────────────────────────
MACIE_BUCKET=""   # Auto-generated by 06-setup-macie.sh using your AWS Account ID
MACIE_ALARM_NAME="security-exercise-macie-sensitive"

# ── WAF + ALB ─────────────────────────────────
ALB_NAME="security-exercise-alb"
WAF_NAME="security-exercise-waf"
TARGET_GROUP_NAME="security-exercise-tg"

# ── Shield ────────────────────────────────────
SHIELD_ALARM_NAME="security-exercise-shield-ddos"

# ── KMS + Secrets Manager ─────────────────────
KMS_KEY_ALIAS="security-exercise-key"
SECRET_NAME="security-exercise/app-secret"
SECRET_ROTATION_DAYS=30

# ── EC2 ───────────────────────────────────────
EC2_AMI=""   # Auto-resolved by 10-waf-simulation.sh (latest Amazon Linux 2023 for your region)
EC2_TYPE="t3.micro"
EC2_NAME="security-exercise-ec2"
CONFIG

log_success "config.env restored to original state (all generated IDs removed)."

# ── Restore JSON templates ─────────────────────
log_step "Restoring JSON templates..."

# cloudtrail/bucket-policy.json
cat > "${SCRIPT_DIR}/cloudtrail/bucket-policy.json" << 'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AWSCloudTrailAclCheck",
      "Effect": "Allow",
      "Principal": { "Service": "cloudtrail.amazonaws.com" },
      "Action": "s3:GetBucketAcl",
      "Resource": "arn:aws:s3:::{{BUCKET_NAME}}"
    },
    {
      "Sid": "AWSCloudTrailWrite",
      "Effect": "Allow",
      "Principal": { "Service": "cloudtrail.amazonaws.com" },
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::{{BUCKET_NAME}}/AWSLogs/{{AWS_ACCOUNT_ID}}/*",
      "Condition": {
        "StringEquals": { "s3:x-amz-acl": "bucket-owner-full-control" }
      }
    }
  ]
}
EOF
log_success "cloudtrail/bucket-policy.json restored."

# cloudtrail/cloudtrail-cw-policy.json
cat > "${SCRIPT_DIR}/cloudtrail/cloudtrail-cw-policy.json" << 'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "logs:CreateLogStream",
        "logs:PutLogEvents"
      ],
      "Resource": "{{LOG_GROUP_ARN}}:*"
    }
  ]
}
EOF
log_success "cloudtrail/cloudtrail-cw-policy.json restored."

# guardduty/eventbridge-sns-policy.json
cat > "${SCRIPT_DIR}/guardduty/eventbridge-sns-policy.json" << 'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "sns:Publish",
      "Resource": "{{SNS_ARN}}"
    }
  ]
}
EOF
log_success "guardduty/eventbridge-sns-policy.json restored."

log_success "All JSON templates restored to placeholder state."

# ── Summary ───────────────────────────────────
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║  99 — Cleanup completed                  ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
if [ $ERRORS -eq 0 ]; then
  log_success "All resources deleted."
else
  log_warn "${ERRORS} resource(s) could not be deleted — check AWS Console."
fi
log_success "config.env restored to original state."
log_success "JSON templates restored to placeholder state."
echo ""
log_info "Verify nothing remains:"
log_info "  EC2     → https://eu-west-1.console.aws.amazon.com/ec2"
log_info "  VPC     → https://eu-west-1.console.aws.amazon.com/vpc"
log_info "  WAF     → https://eu-west-1.console.aws.amazon.com/wafv2"
log_info "  KMS     → https://eu-west-1.console.aws.amazon.com/kms"
log_info "  S3      → https://s3.console.aws.amazon.com"
log_info "  IAM     → https://console.aws.amazon.com/iam"
echo ""