#!/bin/bash

# ─────────────────────────────────────────────
#  menu.sh
#  Interactive control panel for the
#  AWS Security Automated Exercise.
#
#  Uso:
#    chmod +x menu.sh
#    ./menu.sh
# ─────────────────────────────────────────────

GREEN='\033[0;32m'; BLUE='\033[0;34m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; RED='\033[0;31m'; GRAY='\033[0;90m'
BOLD='\033[1m'; NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONF_FILE="${SCRIPT_DIR}/config.env"

run_script() {
  local script="${SCRIPT_DIR}/$1"
  if [ ! -f "$script" ]; then
    echo -e "\n  ${RED}[ERROR]${NC} Script not found: $1"
    read -p "  Press Enter to return..." _
    return
  fi
  echo ""
  bash "$script"
  echo ""
  read -p "$(echo -e "  ${GRAY}Press Enter to return to menu...${NC}")" _
}

get_status() {
  local label="$1"
  local check="$2"
  if eval "$check" > /dev/null 2>&1; then
    echo -e "${GREEN}● ${label}${NC}"
  else
    echo -e "${GRAY}○ ${label}${NC}"
  fi
}

print_header() {
  clear
  echo ""
  echo -e "${CYAN}${BOLD}  ╔═════════════════════════════════════════════════╗${NC}"
  echo -e "${CYAN}${BOLD}  ║                                                 ║${NC}"
  echo -e "${CYAN}${BOLD}  ║      AWS Security Automated Exercise            ║${NC}"
  echo -e "${CYAN}${BOLD}  ║                                                 ║${NC}"
  echo -e "${CYAN}${BOLD}  ╚═════════════════════════════════════════════════╝${NC}"
  echo ""

  if [ -f "$CONF_FILE" ]; then
    source "$CONF_FILE" 2>/dev/null

    # Spinner while AWS status checks run
    (while true; do
      for s in '⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏'; do
        printf "\r  \033[0;90m%s  Checking status...\033[0m" "$s"
        sleep 0.08
      done
    done) &
    SPIN_PID=$!

    # Quick status checks
    VPC_OK=$(aws ec2 describe-vpcs --region "${AWS_REGION}" \
      --filters "Name=tag:Name,Values=${VPC_NAME}" \
      --query 'Vpcs[0].VpcId' --output text 2>/dev/null | grep -v "None" || echo "")
    EC2_OK=$([ -n "${EC2_INSTANCE_ID:-}" ] && \
      aws ec2 describe-instances --region "${AWS_REGION}" \
      --instance-ids "${EC2_INSTANCE_ID}" \
      --query 'Reservations[0].Instances[0].State.Name' \
      --output text 2>/dev/null | grep "running" || echo "")
    TRAIL_OK=$(aws cloudtrail get-trail-status --region "${AWS_REGION}" \
      --name "${TRAIL_NAME}" \
      --query 'IsLogging' --output text 2>/dev/null || echo "")
    WAF_OK=$([ -n "${WAF_ARN:-}" ] && echo "ok" || echo "")

    kill "$SPIN_PID" 2>/dev/null
    wait "$SPIN_PID" 2>/dev/null
    printf "\r\033[K"

    echo -e "  ${GRAY}Region  :${NC} ${AWS_REGION}   ${GRAY}Project :${NC} ${PROJECT_NAME}"
    echo -e "  ${GRAY}VPC     :${NC} $([ -n "$VPC_OK" ] && echo -e "${GREEN}● ${VPC_OK}${NC}" || echo -e "${GRAY}○ not created${NC}")"
    echo -e "  ${GRAY}EC2     :${NC} $([ -n "$EC2_OK" ] && echo -e "${GREEN}● ${EC2_INSTANCE_ID} running${NC}" || echo -e "${GRAY}○ not running${NC}")"
    echo -e "  ${GRAY}Trail   :${NC} $([ "$TRAIL_OK" = "True" ] && echo -e "${GREEN}● logging${NC}" || echo -e "${GRAY}○ not active${NC}")"
    echo -e "  ${GRAY}WAF     :${NC} $([ -n "$WAF_OK" ] && echo -e "${GREEN}● ${WAF_NAME}${NC}" || echo -e "${GRAY}○ not created${NC}")"
  fi

  echo ""
  echo -e "  ${GRAY}─────────────────────────────────────────────────${NC}"
  echo ""
}

# ── Setup menu ────────────────────────────────
menu_setup() {
  while true; do
    print_header
    echo -e "  ${BOLD}${BLUE}[ SETUP — Foundation ]${NC}"
    echo ""
    echo -e "  ${CYAN}01${NC}  IAM — roles, policies, password policy"
    echo -e "  ${CYAN}02${NC}  VPC — security groups, NACL, flow logs"
    echo -e "  ${CYAN}03${NC}  CloudTrail — audit trail, S3, alarms"
    echo ""
    echo -e "  ${BOLD}${BLUE}[ SETUP — Detection (requires account upgrade) ]${NC}"
    echo ""
    echo -e "  ${GRAY}04${NC}  ${GRAY}GuardDuty — threat detection${NC}"
    echo -e "  ${GRAY}05${NC}  ${GRAY}Inspector — vulnerability scanning${NC}"
    echo -e "  ${GRAY}06${NC}  ${GRAY}Macie — S3 sensitive data discovery${NC}"
    echo ""
    echo -e "  ${BOLD}${BLUE}[ SETUP — Protection ]${NC}"
    echo ""
    echo -e "  ${CYAN}07${NC}  WAF + ALB — block SQLi, XSS, rate abuse"
    echo -e "  ${CYAN}08${NC}  Shield — DDoS protection (Standard is free)"
    echo -e "  ${CYAN}09${NC}  KMS + Secrets Manager — encryption"
    echo ""
    echo -e "  ${GRAY}0   Back to main menu${NC}"
    echo ""
    read -p "$(echo -e "  ${BOLD}Select [01-09 / 0]:${NC} ")" OPT
    case $OPT in
      1|01) run_script "01-setup-iam.sh" ;;
      2|02) run_script "02-setup-vpc-security.sh" ;;
      3|03) run_script "03-setup-cloudtrail.sh" ;;
      4|04) run_script "04-setup-guardduty.sh" ;;
      5|05) run_script "05-setup-inspector.sh" ;;
      6|06) run_script "06-setup-macie.sh" ;;
      7|07) run_script "07-setup-waf.sh" ;;
      8|08) run_script "08-setup-shield.sh" ;;
      9|09) run_script "09-setup-kms-secrets.sh" ;;
      0)    return ;;
      *)    echo -e "\n  ${RED}Invalid option.${NC}"; sleep 1 ;;
    esac
  done
}

# ── Simulation + audit menu ───────────────────
menu_tests() {
  while true; do
    print_header
    echo -e "  ${BOLD}${YELLOW}[ SIMULATION + AUDIT ]${NC}"
    echo ""
    echo -e "  ${CYAN}10${NC}  WAF attack simulation — launch EC2 + send real attack payloads"
    echo -e "  ${CYAN}11${NC}  Security audit report — PASS/FAIL/WARN across all controls"
    echo ""
    echo -e "  ${GRAY}0   Back to main menu${NC}"
    echo ""
    read -p "$(echo -e "  ${BOLD}Select [10-11 / 0]:${NC} ")" OPT
    case $OPT in
      10) run_script "10-waf-simulation.sh" ;;
      11) run_script "11-security-audit.sh" ;;
      0)  return ;;
      *)  echo -e "\n  ${RED}Invalid option.${NC}"; sleep 1 ;;
    esac
  done
}

# ── Cleanup menu ──────────────────────────────
menu_cleanup() {
  while true; do
    print_header
    echo -e "  ${BOLD}${RED}[ CLEANUP ]${NC}"
    echo ""
    echo -e "  ${RED}Each option is independent — if one fails,${NC}"
    echo -e "  ${RED}the others continue unaffected.${NC}"
    echo ""
    echo -e "  ${CYAN}99${NC}  ${BOLD}Delete everything${NC} — all AWS resources + restore config.env"
    echo ""
    echo -e "  ${GRAY}Or delete selectively:${NC}"
    echo -e "  ${CYAN}91${NC}  Delete EC2 instance only"
    echo -e "  ${CYAN}92${NC}  Delete WAF + ALB only"
    echo -e "  ${CYAN}93${NC}  Delete CloudTrail + S3 bucket only"
    echo -e "  ${CYAN}94${NC}  Delete VPC + networking only"
    echo -e "  ${CYAN}95${NC}  Delete KMS key + secret only"
    echo -e "  ${CYAN}96${NC}  Delete IAM roles + policies only"
    echo ""
    echo -e "  ${GRAY}0   Back to main menu${NC}"
    echo ""
    read -p "$(echo -e "  ${BOLD}Select [91-99 / 0]:${NC} ")" OPT

    source "$CONF_FILE" 2>/dev/null
    R="--region ${AWS_REGION}"
    if [ -z "${TRAIL_BUCKET:-}" ] || [ -z "${MACIE_BUCKET:-}" ]; then
      _ACCT=$(aws sts get-caller-identity --query Account --output text 2>/dev/null || echo "UNKNOWN")
      TRAIL_BUCKET="${TRAIL_BUCKET:-security-exercise-trail-${_ACCT}}"
      MACIE_BUCKET="${MACIE_BUCKET:-security-exercise-macie-${_ACCT}}"
    fi

    case $OPT in
      99) run_script "99-cleanup.sh" ;;
      91)
        echo ""
        read -p "$(echo -e "  ${YELLOW}Terminate EC2 ${EC2_INSTANCE_ID}? [y/N]:${NC} ")" C
        if [[ "$C" =~ ^[yY]$ ]]; then
          aws ec2 terminate-instances $R \
            --instance-ids "${EC2_INSTANCE_ID}" 2>/dev/null && \
            echo -e "  ${GREEN}[OK]${NC} EC2 terminating." || \
            echo -e "  ${YELLOW}[SKIP]${NC} EC2 not found."
        fi
        read -p "  Press Enter..." _
        ;;
      92)
        echo ""
        [ -n "${ALB_ARN:-}" ] && \
          aws elbv2 delete-load-balancer $R --load-balancer-arn "${ALB_ARN}" 2>/dev/null && \
          echo -e "  ${GREEN}[OK]${NC} ALB deleted." || echo -e "  ${YELLOW}[SKIP]${NC} ALB not found."
        [ -n "${WAF_ARN:-}" ] && {
          WAF_ID=$(echo "${WAF_ARN}" | awk -F'/' '{print $NF}')
          LOCK=$(aws wafv2 get-web-acl $R --name "${WAF_NAME}" \
            --scope REGIONAL --id "${WAF_ID}" \
            --query 'LockToken' --output text 2>/dev/null || echo "")
          [ -n "$LOCK" ] && aws wafv2 delete-web-acl $R \
            --name "${WAF_NAME}" --scope REGIONAL \
            --id "${WAF_ID}" --lock-token "${LOCK}" 2>/dev/null && \
            echo -e "  ${GREEN}[OK]${NC} WAF deleted." || \
            echo -e "  ${YELLOW}[SKIP]${NC} WAF not found."
        }
        read -p "  Press Enter..." _
        ;;
      93)
        echo ""
        aws cloudtrail delete-trail $R --name "${TRAIL_NAME}" 2>/dev/null && \
          echo -e "  ${GREEN}[OK]${NC} Trail deleted." || echo -e "  ${YELLOW}[SKIP]${NC} Trail not found."
        aws s3 rb "s3://${TRAIL_BUCKET}" --force 2>/dev/null && \
          echo -e "  ${GREEN}[OK]${NC} S3 bucket deleted." || echo -e "  ${YELLOW}[SKIP]${NC} Bucket not found."
        read -p "  Press Enter..." _
        ;;
      94)
        echo ""
        aws ec2 delete-vpc $R --vpc-id "${VPC_ID:-none}" 2>/dev/null && \
          echo -e "  ${GREEN}[OK]${NC} VPC deleted (run 99 for full network cleanup)." || \
          echo -e "  ${YELLOW}[SKIP]${NC} VPC not found or has dependencies."
        read -p "  Press Enter..." _
        ;;
      95)
        echo ""
        aws secretsmanager delete-secret $R \
          --secret-id "${SECRET_NAME}" \
          --force-delete-without-recovery 2>/dev/null && \
          echo -e "  ${GREEN}[OK]${NC} Secret deleted." || echo -e "  ${YELLOW}[SKIP]${NC} Secret not found."
        [ -n "${KMS_KEY_ID:-}" ] && \
          aws kms schedule-key-deletion $R \
            --key-id "${KMS_KEY_ID}" \
            --pending-window-in-days 7 2>/dev/null && \
          echo -e "  ${GREEN}[OK]${NC} KMS key scheduled for deletion." || \
          echo -e "  ${YELLOW}[SKIP]${NC} KMS key not found."
        read -p "  Press Enter..." _
        ;;
      96)
        echo ""
        AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text 2>/dev/null)
        POLICY_ARN="arn:aws:iam::${AWS_ACCOUNT_ID}:policy/${IAM_POLICY_NAME}"
        aws iam detach-role-policy --role-name "${IAM_ROLE_NAME}" \
          --policy-arn "${POLICY_ARN}" 2>/dev/null || true
        aws iam delete-role --role-name "${IAM_ROLE_NAME}" 2>/dev/null && \
          echo -e "  ${GREEN}[OK]${NC} EC2 role deleted." || echo -e "  ${YELLOW}[SKIP]${NC} Role not found."
        aws iam delete-policy --policy-arn "${POLICY_ARN}" 2>/dev/null && \
          echo -e "  ${GREEN}[OK]${NC} Policy deleted." || echo -e "  ${YELLOW}[SKIP]${NC} Policy not found."
        read -p "  Press Enter..." _
        ;;
      0) return ;;
      *) echo -e "\n  ${RED}Invalid option.${NC}"; sleep 1 ;;
    esac
  done
}

# ── Main menu ─────────────────────────────────
while true; do
  print_header
  echo -e "  ${BOLD}What do you want to do?${NC}"
  echo ""
  echo -e "  ${CYAN}${BOLD}1${NC}  ${BOLD}Setup${NC}              ${GRAY}Scripts 01–09 · build the security stack${NC}"
  echo ""
  echo -e "  ${YELLOW}${BOLD}2${NC}  ${BOLD}Simulation + Audit${NC} ${GRAY}Scripts 10–11 · attack and audit${NC}"
  echo ""
  echo -e "  ${RED}${BOLD}3${NC}  ${BOLD}Cleanup${NC}            ${GRAY}Scripts 91–99 · delete resources${NC}"
  echo ""
  echo -e "  ${GRAY}q   Exit${NC}"
  echo ""
  read -p "$(echo -e "  ${BOLD}Select [1/2/3/q]:${NC} ")" OPT
  case $OPT in
    1) menu_setup ;;
    2) menu_tests ;;
    3) menu_cleanup ;;
    q|Q) echo -e "\n  ${GRAY}Goodbye.${NC}\n"; exit 0 ;;
    *) echo -e "\n  ${RED}Invalid option.${NC}"; sleep 1 ;;
  esac
done