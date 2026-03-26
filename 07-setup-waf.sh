#!/bin/bash
set -e
export MSYS_NO_PATHCONV=1

# ─────────────────────────────────────────────
#  07-setup-waf.sh
#  Configura WAF + ALB delante de la app:
#    1. Target group apuntando al EC2
#    2. Application Load Balancer (WAF requiere ALB)
#    3. WAF Web ACL con reglas gestionadas por AWS
#    4. Asociar WAF al ALB
#
#  JSON templates en: waf/
#
#  PREREQUISITO: EC2 debe estar corriendo.
#  Si no tienes EC2 aun, el target group se crea
#  vacio y puede registrarse despues.
#
#  Uso:
#    chmod +x 07-setup-waf.sh
#    ./07-setup-waf.sh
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
WAF_DIR="${SCRIPT_DIR}/waf"

[ ! -f "$CONF_FILE" ] && log_error "config.env not found"
[ ! -d "$WAF_DIR"   ] && log_error "waf/ directory not found at: ${WAF_DIR}"
[ ! -f "${WAF_DIR}/web-acl.json" ] && log_error "Missing template: waf/web-acl.json"

source "$CONF_FILE"
R="--region ${AWS_REGION}"

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║      07 — WAF + ALB setup                ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_info "ALB         : ${ALB_NAME}"
log_info "WAF         : ${WAF_NAME}"
log_info "Target group: ${TARGET_GROUP_NAME}"
log_info "VPC         : ${VPC_ID}"
log_info "Subnet      : ${SUBNET_ID}"
log_info "Region      : ${AWS_REGION}"

AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)

# ── 1. Target Group ───────────────────────────
log_step "1/4 — Creating Target Group..."

EXISTING_TG=$(aws elbv2 describe-target-groups $R \
  --names "${TARGET_GROUP_NAME}" \
  --query 'TargetGroups[0].TargetGroupArn' \
  --output text 2>/dev/null | grep -v "None" || echo "")

if [ -n "$EXISTING_TG" ]; then
  TG_ARN="$EXISTING_TG"
  log_warn "Target Group already exists: ${TG_ARN}"
else
  HEALTH_PATH="/health"
  TG_ARN=$(aws elbv2 create-target-group $R \
    --name "${TARGET_GROUP_NAME}" \
    --protocol HTTP \
    --port 3000 \
    --vpc-id "${VPC_ID}" \
    --target-type instance \
    --health-check-protocol HTTP \
    --health-check-path "${HEALTH_PATH}" \
    --health-check-interval-seconds 30 \
    --healthy-threshold-count 2 \
    --unhealthy-threshold-count 3 \
    --query 'TargetGroups[0].TargetGroupArn' \
    --output text)
  log_success "Target Group created: ${TG_ARN}"
  log_info "  Protocol    : HTTP → port 3000"
  log_info "  Health check: GET /health"
fi

grep -q "^TG_ARN=" "$CONF_FILE" && \
  sed -i "s|^TG_ARN=.*|TG_ARN=\"${TG_ARN}\"|" "$CONF_FILE" || \
  echo "TG_ARN=\"${TG_ARN}\"" >> "$CONF_FILE"

# Register EC2 if it exists
if [ -n "${EC2_INSTANCE_ID:-}" ]; then
  log_info "Registering EC2 instance ${EC2_INSTANCE_ID} with target group..."
  aws elbv2 register-targets $R \
    --target-group-arn "${TG_ARN}" \
    --targets "Id=${EC2_INSTANCE_ID},Port=3000"
  log_success "EC2 registered with target group."
else
  log_warn "EC2_INSTANCE_ID not set in config.env — target group created empty."
  log_info "  Register later with:"
  log_info "  aws elbv2 register-targets --target-group-arn ${TG_ARN} --targets Id=<EC2_ID>,Port=3000"
fi

# ── 2. ALB ────────────────────────────────────
log_step "2/4 — Creating Application Load Balancer..."

# ALB needs at least 2 subnets in different AZs
# We use our subnet + look for any other subnet in the VPC
SUBNET2=$(aws ec2 describe-subnets $R \
  --filters "Name=vpc-id,Values=${VPC_ID}" \
  --query "Subnets[?SubnetId!='${SUBNET_ID}'] | [0].SubnetId" \
  --output text 2>/dev/null | grep -v "None" || echo "")

if [ -z "$SUBNET2" ]; then
  log_warn "Only one subnet found. Creating a second subnet in eu-west-1b for ALB..."
  SUBNET2=$(aws ec2 create-subnet $R \
    --vpc-id "${VPC_ID}" \
    --cidr-block "10.0.2.0/24" \
    --availability-zone "${AWS_REGION}b" \
    --query 'Subnet.SubnetId' --output text)
  aws ec2 create-tags $R \
    --resources "${SUBNET2}" \
    --tags Key=Name,Value="${VPC_NAME}-public-subnet-2" Key=Project,Value="${PROJECT_NAME}"
  aws ec2 modify-subnet-attribute $R \
    --subnet-id "${SUBNET2}" --map-public-ip-on-launch

  # Associate with route table
  aws ec2 associate-route-table $R \
    --route-table-id "${RTB_ID}" \
    --subnet-id "${SUBNET2}" 2>/dev/null || true
  log_success "Second subnet created: ${SUBNET2} (${AWS_REGION}b)"
fi

grep -q "^SUBNET2_ID=" "$CONF_FILE" && \
  sed -i "s|^SUBNET2_ID=.*|SUBNET2_ID=\"${SUBNET2}\"|" "$CONF_FILE" || \
  echo "SUBNET2_ID=\"${SUBNET2}\"" >> "$CONF_FILE"

EXISTING_ALB=$(aws elbv2 describe-load-balancers $R \
  --names "${ALB_NAME}" \
  --query 'LoadBalancers[0].LoadBalancerArn' \
  --output text 2>/dev/null | grep -v "None" || echo "")

if [ -n "$EXISTING_ALB" ]; then
  ALB_ARN="$EXISTING_ALB"
  ALB_DNS=$(aws elbv2 describe-load-balancers $R \
    --load-balancer-arns "${ALB_ARN}" \
    --query 'LoadBalancers[0].DNSName' --output text)
  log_warn "ALB already exists: ${ALB_DNS}"
else
  ALB_ARN=$(aws elbv2 create-load-balancer $R \
    --name "${ALB_NAME}" \
    --subnets "${SUBNET_ID}" "${SUBNET2}" \
    --security-groups "${SG_ID}" \
    --scheme internet-facing \
    --type application \
    --ip-address-type ipv4 \
    --query 'LoadBalancers[0].LoadBalancerArn' \
    --output text)
  ALB_DNS=$(aws elbv2 describe-load-balancers $R \
    --load-balancer-arns "${ALB_ARN}" \
    --query 'LoadBalancers[0].DNSName' --output text)
  log_success "ALB created: ${ALB_DNS}"
  log_info "  Scheme  : internet-facing"
  log_info "  Subnets : ${SUBNET_ID} + ${SUBNET2}"

  # Create HTTP listener
  aws elbv2 create-listener $R \
    --load-balancer-arn "${ALB_ARN}" \
    --protocol HTTP \
    --port 80 \
    --default-actions "Type=forward,TargetGroupArn=${TG_ARN}"
  log_success "HTTP listener created: port 80 → target group"
fi

grep -q "^ALB_ARN=" "$CONF_FILE" && \
  sed -i "s|^ALB_ARN=.*|ALB_ARN=\"${ALB_ARN}\"|" "$CONF_FILE" || \
  echo "ALB_ARN=\"${ALB_ARN}\"" >> "$CONF_FILE"
grep -q "^ALB_DNS=" "$CONF_FILE" && \
  sed -i "s|^ALB_DNS=.*|ALB_DNS=\"${ALB_DNS}\"|" "$CONF_FILE" || \
  echo "ALB_DNS=\"${ALB_DNS}\"" >> "$CONF_FILE"

# ── 3. WAF Web ACL ────────────────────────────
log_step "3/4 — Creating WAF Web ACL..."

EXISTING_WAF=$(aws wafv2 list-web-acls $R \
  --scope REGIONAL \
  --query "WebACLs[?Name=='${WAF_NAME}'].ARN | [0]" \
  --output text 2>/dev/null | grep -v "None" || echo "")

if [ -n "$EXISTING_WAF" ]; then
  WAF_ARN="$EXISTING_WAF"
  log_warn "WAF Web ACL already exists: ${WAF_ARN}"
else
  WAF_DOC=$(render_template "${WAF_DIR}/web-acl.json" \
    WAF_NAME "${WAF_NAME}" \
    PROJECT_NAME "${PROJECT_NAME}")

  WAF_ARN=$(aws wafv2 create-web-acl $R \
    --scope REGIONAL \
    --cli-input-json "${WAF_DOC}" \
    --query 'Summary.ARN' --output text)
  log_success "WAF Web ACL created: ${WAF_ARN}"
  log_info "  Rule 1: AWSManagedRulesCommonRuleSet   (XSS, path traversal, etc.)"
  log_info "  Rule 2: AWSManagedRulesSQLiRuleSet      (SQL injection)"
  log_info "  Rule 3: AWSManagedRulesKnownBadInputsRuleSet (Log4j, SSRF...)"
  log_info "  Rule 4: AWSManagedRulesAmazonIpReputationList (known bad IPs)"
  log_info "  Rule 5: RateLimitRule (block > 100 req/min per IP)"
fi

grep -q "^WAF_ARN=" "$CONF_FILE" && \
  sed -i "s|^WAF_ARN=.*|WAF_ARN=\"${WAF_ARN}\"|" "$CONF_FILE" || \
  echo "WAF_ARN=\"${WAF_ARN}\"" >> "$CONF_FILE"

# ── 4. Associate WAF with ALB ─────────────────
log_step "4/4 — Associating WAF with ALB..."

EXISTING_ASSOC=$(aws wafv2 get-web-acl-for-resource $R \
  --resource-arn "${ALB_ARN}" \
  --query 'WebACL.Name' --output text 2>/dev/null | grep -v "None" || echo "")

if [ -n "$EXISTING_ASSOC" ]; then
  log_warn "WAF already associated with ALB: ${EXISTING_ASSOC}"
else
  MAX_RETRIES=6
  RETRY_DELAY=15
  for i in $(seq 1 $MAX_RETRIES); do
    if aws wafv2 associate-web-acl $R \
        --web-acl-arn "${WAF_ARN}" \
        --resource-arn "${ALB_ARN}" 2>/dev/null; then
      log_success "WAF associated with ALB."
      log_info "  All requests to ${ALB_DNS} now pass through WAF first"
      break
    fi
    if [ $i -eq $MAX_RETRIES ]; then
      log_error "Failed to associate WAF with ALB after ${MAX_RETRIES} attempts."
    fi
    log_warn "Resources not ready yet, retrying in ${RETRY_DELAY}s... (${i}/${MAX_RETRIES})"
    sleep $RETRY_DELAY
  done
fi

# ── Summary ───────────────────────────────────
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║  07 — WAF + ALB setup completed          ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_success "ALB         : ${ALB_DNS}"
log_success "WAF         : ${WAF_NAME} (5 rules active)"
log_success "Target group: ${TG_ARN}"
echo ""
echo -e "${CYAN}${BOLD}── How to verify in the AWS Console ────────────────${NC}"
echo ""
echo -e "  ${BOLD}1. Load Balancer${NC}"
echo -e "     EC2 → Load Balancers → '${ALB_NAME}'"
echo -e "     ${YELLOW}→ State: Active · DNS: ${ALB_DNS}${NC}"
echo -e "     ${YELLOW}→ Listeners: HTTP:80 → target group${NC}"
echo ""
echo -e "  ${BOLD}2. WAF Web ACL${NC}"
echo -e "     WAF → Web ACLs → '${WAF_NAME}'"
echo -e "     ${YELLOW}→ 5 rules listed · Associated resources: ${ALB_NAME}${NC}"
echo -e "     ${YELLOW}→ Sampled requests tab — shows recent traffic decisions${NC}"
echo ""
echo -e "  ${BOLD}3. WAF rules detail${NC}"
echo -e "     ${YELLOW}→ CommonRuleSet: blocks ~700 common attack patterns${NC}"
echo -e "     ${YELLOW}→ SQLiRuleSet: specifically targets SQL injection${NC}"
echo -e "     ${YELLOW}→ KnownBadInputs: Log4Shell, SSRF, path traversal${NC}"
echo -e "     ${YELLOW}→ IpReputationList: AWS threat intel feed of bad IPs${NC}"
echo -e "     ${YELLOW}→ RateLimitRule: blocks IP after 100 req/min${NC}"
echo ""
echo -e "  ${BOLD}4. Test WAF is working (step 10 does this properly)${NC}"
echo -e "     Try a basic SQLi payload from your browser:"
echo -e "     ${YELLOW}→ http://${ALB_DNS}/?id=1' OR '1'='1${NC}"
echo -e "     ${YELLOW}→ Should return 403 Forbidden — WAF blocked it${NC}"
echo ""