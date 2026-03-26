#!/bin/bash
set -e

# ─────────────────────────────────────────────
#  01-setup-iam.sh
#  Configura la base de identidad y acceso (IAM):
#    1. Password policy de la cuenta
#    2. IAM policy de minimo privilegio
#    3. IAM role para instancias EC2
#    4. Instance profile
#    5. IAM group con la policy adjunta
#
#  Uso:
#    chmod +x 01-setup-iam.sh
#    ./01-setup-iam.sh
#
#  Configuracion en: config.env
#  JSON policies en: iam/
# ─────────────────────────────────────────────

GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

log_info()    { echo -e "${BLUE}[INFO]${NC}  $1"; }
log_success() { echo -e "${GREEN}[OK]${NC}    $1"; }
log_warn()    { echo -e "${YELLOW}[WARN]${NC}  $1"; }
log_step()    { echo -e "\n${CYAN}${BOLD}▶ $1${NC}"; }
log_error()   { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONF_FILE="${SCRIPT_DIR}/config.env"
IAM_DIR="${SCRIPT_DIR}/iam"

[ ! -f "$CONF_FILE" ] && log_error "config.env not found at: ${CONF_FILE}"
[ ! -d "$IAM_DIR"   ] && log_error "iam/ directory not found at: ${IAM_DIR}"

source "$CONF_FILE"

POLICY_FILE="${IAM_DIR}/least-privilege-policy.json"
TRUST_FILE="${IAM_DIR}/ec2-trust-policy.json"

[ ! -f "$POLICY_FILE" ] && log_error "Missing: ${POLICY_FILE}"
[ ! -f "$TRUST_FILE"  ] && log_error "Missing: ${TRUST_FILE}"

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║      01 — IAM setup                      ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_info "Project     : ${PROJECT_NAME}"
log_info "Policy      : ${IAM_POLICY_NAME}"
log_info "Role        : ${IAM_ROLE_NAME}"
log_info "Group       : ${IAM_GROUP_NAME}"
log_info "Profile     : ${IAM_INSTANCE_PROFILE}"
log_info "Policy file : iam/least-privilege-policy.json"
log_info "Trust file  : iam/ec2-trust-policy.json"

log_info "Resolving AWS Account ID..."
AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
[ -z "$AWS_ACCOUNT_ID" ] && log_error "Could not resolve Account ID."
log_success "Account ID: ${AWS_ACCOUNT_ID}"

# ── 1. Password policy ────────────────────────
log_step "1/5 — Applying account password policy..."
aws iam update-account-password-policy \
  --minimum-password-length 14 \
  --require-symbols \
  --require-numbers \
  --require-uppercase-characters \
  --require-lowercase-characters \
  --allow-users-to-change-password \
  --max-password-age 90 \
  --password-reuse-prevention 5 \
  --no-hard-expiry
log_success "Password policy applied."
log_info "  Min length    : 14 characters"
log_info "  Complexity    : upper + lower + numbers + symbols"
log_info "  Max age       : 90 days"
log_info "  Prevent reuse : last 5 passwords"

# ── 2. IAM least privilege policy ────────────
log_step "2/5 — Creating least privilege IAM policy..."

POLICY_ARN="arn:aws:iam::${AWS_ACCOUNT_ID}:policy/${IAM_POLICY_NAME}"

EXISTING=$(aws iam get-policy \
  --policy-arn "$POLICY_ARN" \
  --query 'Policy.PolicyName' \
  --output text 2>/dev/null || echo "NOT_FOUND")

if [ "$EXISTING" != "NOT_FOUND" ]; then
  log_warn "Policy already exists — recreating."
  aws iam list-policy-versions \
    --policy-arn "$POLICY_ARN" \
    --query 'Versions[?!IsDefaultVersion].VersionId' \
    --output text | tr '\t' '\n' | while read VER; do
      [ -n "$VER" ] && aws iam delete-policy-version \
        --policy-arn "$POLICY_ARN" --version-id "$VER" 2>/dev/null || true
  done
  aws iam delete-policy --policy-arn "$POLICY_ARN" 2>/dev/null || true
fi

POLICY_ARN=$(aws iam create-policy \
  --policy-name "${IAM_POLICY_NAME}" \
  --policy-document "$(cat "$POLICY_FILE")" \
  --description "Least privilege policy for ${PROJECT_NAME} exercise" \
  --query 'Policy.Arn' \
  --output text)

log_success "Policy created: ${POLICY_ARN}"

# ── 3. IAM role for EC2 ───────────────────────
log_step "3/5 — Creating IAM role for EC2 instances..."

# Clean up if exists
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
  --instance-profile-name "${IAM_INSTANCE_PROFILE}" 2>/dev/null || true
aws iam delete-role \
  --role-name "${IAM_ROLE_NAME}" 2>/dev/null || true

aws iam create-role \
  --role-name "${IAM_ROLE_NAME}" \
  --assume-role-policy-document "$(cat "$TRUST_FILE")" \
  --description "EC2 role for ${PROJECT_NAME} - no hardcoded credentials needed" \
  --output table

aws iam attach-role-policy \
  --role-name "${IAM_ROLE_NAME}" \
  --policy-arn "${POLICY_ARN}"
log_success "Least privilege policy attached to role."

aws iam attach-role-policy \
  --role-name "${IAM_ROLE_NAME}" \
  --policy-arn "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
log_success "SSM policy attached — EC2 accessible via Session Manager (no SSH keys needed)."

# ── 4. Instance profile ───────────────────────
log_step "4/5 — Creating instance profile..."
aws iam create-instance-profile \
  --instance-profile-name "${IAM_INSTANCE_PROFILE}"
aws iam add-role-to-instance-profile \
  --instance-profile-name "${IAM_INSTANCE_PROFILE}" \
  --role-name "${IAM_ROLE_NAME}"
log_success "Instance profile '${IAM_INSTANCE_PROFILE}' created and linked to role."

# ── 5. IAM group ──────────────────────────────
log_step "5/5 — Creating IAM group..."
aws iam create-group \
  --group-name "${IAM_GROUP_NAME}" 2>/dev/null && \
  log_success "Group '${IAM_GROUP_NAME}' created." || \
  log_warn "Group already exists — updating policy attachment."

aws iam attach-group-policy \
  --group-name "${IAM_GROUP_NAME}" \
  --policy-arn "${POLICY_ARN}"
log_success "Policy attached to group '${IAM_GROUP_NAME}'."

# ── Summary ───────────────────────────────────
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║  01 — IAM setup completed                ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_success "Password policy   : applied to account"
log_success "IAM policy        : ${POLICY_ARN}"
log_success "IAM role          : ${IAM_ROLE_NAME}"
log_success "Instance profile  : ${IAM_INSTANCE_PROFILE}"
log_success "IAM group         : ${IAM_GROUP_NAME}"
echo ""
echo -e "${CYAN}${BOLD}── How to verify in the AWS Console ────────────────${NC}"
echo ""
echo -e "  ${BOLD}1. Password policy${NC}"
echo -e "     IAM → Account settings → Password policy"
echo -e "     ${YELLOW}→ Min 14 chars, complexity enabled, 90-day expiry${NC}"
echo ""
echo -e "  ${BOLD}2. IAM policy${NC}"
echo -e "     IAM → Policies → search '${IAM_POLICY_NAME}'"
echo -e "     ${YELLOW}→ JSON tab: verify the 7 permission blocks${NC}"
echo ""
echo -e "  ${BOLD}3. IAM role${NC}"
echo -e "     IAM → Roles → search '${IAM_ROLE_NAME}'"
echo -e "     ${YELLOW}→ Permissions: our policy + AmazonSSMManagedInstanceCore${NC}"
echo -e "     ${YELLOW}→ Trust relationships: ec2.amazonaws.com as principal${NC}"
echo ""
echo -e "  ${BOLD}4. Instance profile${NC}"
echo -e "     IAM → Roles → '${IAM_ROLE_NAME}' → Instance profile ARN${NC}"
echo -e "     ${YELLOW}→ arn:aws:iam::${AWS_ACCOUNT_ID}:instance-profile/${IAM_INSTANCE_PROFILE}${NC}"
echo ""
echo -e "  ${BOLD}5. IAM group${NC}"
echo -e "     IAM → User groups → '${IAM_GROUP_NAME}' → Permissions tab${NC}"
echo -e "     ${YELLOW}→ '${IAM_POLICY_NAME}' should be listed${NC}"
echo ""
echo -e "  ${BOLD}CLI quick checks:${NC}"
echo -e "     aws iam get-account-password-policy"
echo -e "     aws iam get-policy --policy-arn ${POLICY_ARN}"
echo -e "     aws iam get-role --role-name ${IAM_ROLE_NAME}"
echo -e "     aws iam get-instance-profile --instance-profile-name ${IAM_INSTANCE_PROFILE}"
echo -e "     aws iam get-group --group-name ${IAM_GROUP_NAME}"
echo ""