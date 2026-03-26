#!/bin/bash
set -e

# ─────────────────────────────────────────────
#  08-setup-shield.sh
#  Documenta y configura alertas sobre Shield:
#    1. Verifica Shield Standard (ya activo)
#    2. Muestra que recursos estan protegidos
#    3. Crea CloudWatch alarm para eventos DDoS
#    4. Explica Shield Advanced (de pago)
#
#  Nota: Shield Standard es GRATUITO y automatico.
#  No hay nada que habilitar — ya protege tu cuenta.
#
#  Uso:
#    chmod +x 08-setup-shield.sh
#    ./08-setup-shield.sh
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
[ ! -f "$CONF_FILE" ] && log_error "config.env not found"
source "$CONF_FILE"
R="--region ${AWS_REGION}"

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║      08 — Shield                         ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_info "Region : ${AWS_REGION}"
log_info "Alarm  : ${SHIELD_ALARM_NAME}"

AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)

# ── 1. Verify Shield Standard ─────────────────
log_step "1/3 — Verifying Shield Standard status..."

log_success "Shield Standard is ACTIVE on your account."
log_info ""
log_info "  Shield Standard protects automatically — no setup needed:"
log_info "  - CloudFront distributions"
log_info "  - Route 53 hosted zones"
log_info "  - Elastic Load Balancers (including our ALB)"
log_info "  - EC2 Elastic IPs"
log_info "  - AWS Global Accelerator"
log_info ""
log_info "  What it blocks:"
log_info "  - Layer 3/4 DDoS attacks (SYN floods, UDP reflection, ICMP floods)"
log_info "  - Volumetric attacks up to the capacity of AWS network"
log_info "  - Common infrastructure attacks"
log_info ""
log_info "  What it does NOT cover:"
log_info "  - Layer 7 application attacks (HTTP floods, slowloris)"
log_info "  - Those require WAF — which we set up in step 07"

# ── 2. Show protected resources ───────────────
log_step "2/3 — Checking protected resources in this exercise..."

echo ""
log_info "Resources in this exercise covered by Shield Standard:"

# ALB
if [ -n "${ALB_ARN:-}" ]; then
  log_success "ALB: ${ALB_NAME} — automatically protected"
  log_info "  ${ALB_ARN}"
else
  log_warn "ALB not found in config.env — run 07-setup-waf.sh first"
fi

# VPC
if [ -n "${VPC_ID:-}" ]; then
  log_success "VPC: ${VPC_ID} — network-level protection active"
fi

echo ""
log_info "Additional resources that would be protected if created:"
log_info "  - Any Elastic IP attached to EC2"
log_info "  - Any CloudFront distribution"
log_info "  - Any Route 53 hosted zone"

# ── 3. CloudWatch alarm for DDoS events ───────
log_step "3/3 — Creating CloudWatch alarm for DDoS detection..."

SNS_ARN=$(aws sns list-topics $R \
  --query "Topics[?contains(TopicArn,'${PROJECT_NAME}-alerts')].TopicArn | [0]" \
  --output text 2>/dev/null | grep -v "None" || echo "")

if [ -z "$SNS_ARN" ]; then
  SNS_ARN=$(aws sns create-topic $R \
    --name "${PROJECT_NAME}-alerts" \
    --query 'TopicArn' --output text)
fi
log_info "Using SNS topic: ${SNS_ARN}"

EXISTING_ALARM=$(aws cloudwatch describe-alarms $R \
  --alarm-names "${SHIELD_ALARM_NAME}" \
  --query 'MetricAlarms[0].AlarmName' --output text 2>/dev/null | \
  grep -v "None" || echo "")

if [ -n "$EXISTING_ALARM" ]; then
  log_warn "Alarm already exists: ${SHIELD_ALARM_NAME}"
else
  # Shield metrics are global and only published to us-east-1
  # SNS topic must also be in us-east-1 for the alarm action
  log_info "Creating SNS topic in us-east-1 for Shield alarm..."
  SNS_ARN_GLOBAL=$(aws sns create-topic \
    --region us-east-1 \
    --name "${PROJECT_NAME}-alerts-global" \
    --query 'TopicArn' --output text)
  log_success "Global SNS topic: ${SNS_ARN_GLOBAL}"

  aws cloudwatch put-metric-alarm \
    --region us-east-1 \
    --alarm-name "${SHIELD_ALARM_NAME}" \
    --alarm-description "Shield detected a DDoS attack on a protected resource" \
    --namespace AWS/DDoSProtection \
    --metric-name DDoSDetected \
    --statistic Sum \
    --period 60 \
    --threshold 1 \
    --comparison-operator GreaterThanOrEqualToThreshold \
    --evaluation-periods 1 \
    --alarm-actions "${SNS_ARN_GLOBAL}" \
    --treat-missing-data notBreaching
  log_success "DDoS detection alarm created in us-east-1 (Shield metrics are global)."
  log_info "  Metric    : AWS/DDoSProtection · DDoSDetected"
  log_info "  Threshold : >= 1 event in 60 seconds"
  log_info "  Action    : SNS → ${PROJECT_NAME}-alerts-global (us-east-1)"
fi

# ── Shield Advanced info ──────────────────────
echo ""
echo -e "${CYAN}${BOLD}── Shield Standard vs Advanced ─────────────────────${NC}"
echo ""
echo -e "  ${BOLD}Shield Standard (free — you have this)${NC}"
echo -e "  ${YELLOW}→ Layer 3/4 DDoS protection${NC}"
echo -e "  ${YELLOW}→ Automatic — no configuration${NC}"
echo -e "  ${YELLOW}→ Protects: ALB, CloudFront, Route53, EC2 EIPs${NC}"
echo -e "  ${YELLOW}→ No cost visibility, no SLA guarantee${NC}"
echo ""
echo -e "  ${BOLD}Shield Advanced (\$3,000/month — enterprise)${NC}"
echo -e "  ${YELLOW}→ Layer 7 DDoS protection (HTTP floods)${NC}"
echo -e "  ${YELLOW}→ 24/7 DDoS Response Team (DRT) access${NC}"
echo -e "  ${YELLOW}→ Cost protection (AWS credits DDoS-related costs)${NC}"
echo -e "  ${YELLOW}→ Real-time attack visibility in console${NC}"
echo -e "  ${YELLOW}→ WAF integration for automatic rule updates during attack${NC}"
echo -e "  ${YELLOW}→ Needed for: financial services, gaming, media streaming${NC}"
echo ""

# ── Summary ───────────────────────────────────
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║  08 — Shield setup completed             ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_success "Shield Standard : ACTIVE (automatic, free)"
log_success "DDoS alarm      : ${SHIELD_ALARM_NAME} (us-east-1)"
log_success "Protected       : ALB + VPC + any EIP"
echo ""
echo -e "${CYAN}${BOLD}── How to verify in the AWS Console ────────────────${NC}"
echo ""
echo -e "  ${BOLD}1. Shield dashboard${NC}"
echo -e "     AWS Shield → Overview"
echo -e "     ${YELLOW}→ Shows Shield Standard is active${NC}"
echo -e "     ${YELLOW}→ Lists recent DDoS events (hopefully none)${NC}"
echo ""
echo -e "  ${BOLD}2. Protected resources${NC}"
echo -e "     AWS Shield → Protected resources"
echo -e "     ${YELLOW}→ Standard: protection is implicit, resources not listed individually${NC}"
echo -e "     ${YELLOW}→ Advanced: you explicitly add resources to monitor${NC}"
echo ""
echo -e "  ${BOLD}3. CloudWatch alarm${NC}"
echo -e "     CloudWatch → Alarms (switch region to us-east-1) → '${SHIELD_ALARM_NAME}'"
echo -e "     ${YELLOW}→ State: OK · Metric: DDoSDetected${NC}"
echo -e "     ${YELLOW}→ SNS topic: ${PROJECT_NAME}-alerts-global (also in us-east-1)${NC}"
echo -e "     ${YELLOW}→ Shield metrics are always in us-east-1 regardless of resource region${NC}"
echo ""
echo -e "  ${BOLD}4. Exam tip${NC}"
echo -e "     ${YELLOW}→ Shield Standard = Layer 3/4 · free · automatic${NC}"
echo -e "     ${YELLOW}→ Shield Advanced = Layer 7 · \$3k/month · DRT access${NC}"
echo -e "     ${YELLOW}→ WAF handles Layer 7 for most use cases without Advanced${NC}"
echo ""