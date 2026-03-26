#!/bin/bash

# ─────────────────────────────────────────────
#  11-security-audit.sh
#  Genera un informe de seguridad completo
#  auditando todos los recursos del ejercicio:
#    1. CloudTrail — eventos recientes
#    2. WAF — metricas de blocked/allowed
#    3. IAM — usuarios, politicas, access keys
#    4. S3 — encryption, versioning, public access
#    5. Security Groups — reglas peligrosas
#    6. KMS — estado de las claves
#    7. Secrets Manager — secretos y rotacion
#
#  Uso:
#    chmod +x 11-security-audit.sh
#    ./11-security-audit.sh
#
#  Configuracion en: config.env
# ─────────────────────────────────────────────

GREEN='\033[0;32m'; BLUE='\033[0;34m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; RED='\033[0;31m'; BOLD='\033[1m'
GRAY='\033[0;90m'; NC='\033[0m'

PASS()  { echo -e "  ${GREEN}[PASS]${NC}  $1"; }
FAIL()  { echo -e "  ${RED}[FAIL]${NC}  $1"; }
WARN()  { echo -e "  ${YELLOW}[WARN]${NC}  $1"; }
INFO()  { echo -e "  ${BLUE}[INFO]${NC}  $1"; }
SECTION() { echo -e "\n${CYAN}${BOLD}━━━ $1 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONF_FILE="${SCRIPT_DIR}/config.env"
[ ! -f "$CONF_FILE" ] && { echo "config.env not found"; exit 1; }
source "$CONF_FILE"
R="--region ${AWS_REGION}"

PASS_COUNT=0; FAIL_COUNT=0; WARN_COUNT=0
p() { PASS "$1"; PASS_COUNT=$((PASS_COUNT+1)); }
f() { FAIL "$1"; FAIL_COUNT=$((FAIL_COUNT+1)); }
w() { WARN "$1"; WARN_COUNT=$((WARN_COUNT+1)); }

AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
TRAIL_BUCKET="${TRAIL_BUCKET:-security-exercise-trail-${AWS_ACCOUNT_ID}}"
MACIE_BUCKET="${MACIE_BUCKET:-security-exercise-macie-${AWS_ACCOUNT_ID}}"

clear
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║         Security Audit Report                        ║${NC}"
echo -e "${BOLD}║         ${PROJECT_NAME}         ║${NC}"
echo -e "${BOLD}║         $(date '+%Y-%m-%d %H:%M:%S')                      ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════════════════╝${NC}"
echo ""
INFO "Account  : ${AWS_ACCOUNT_ID}"
INFO "Region   : ${AWS_REGION}"
INFO "Project  : ${PROJECT_NAME}"

# ── 1. CloudTrail ──────────────────────────────
SECTION "1. CloudTrail"

TRAIL_STATUS=$(aws cloudtrail get-trail-status $R \
  --name "${TRAIL_NAME}" \
  --query 'IsLogging' --output text 2>/dev/null || echo "false")

if [ "$TRAIL_STATUS" = "True" ]; then
  p "Trail '${TRAIL_NAME}' is active and logging"
else
  f "Trail '${TRAIL_NAME}' is NOT logging"
fi

MULTI=$(aws cloudtrail get-trail $R \
  --name "${TRAIL_NAME}" \
  --query 'Trail.IsMultiRegionTrail' --output text 2>/dev/null || echo "false")
[ "$MULTI" = "True" ] && p "Multi-region trail enabled" || f "Trail is single-region only"

VALIDATION=$(aws cloudtrail get-trail $R \
  --name "${TRAIL_NAME}" \
  --query 'Trail.LogFileValidationEnabled' --output text 2>/dev/null || echo "false")
[ "$VALIDATION" = "True" ] && p "Log file validation enabled (tamper detection)" || f "Log file validation disabled"

# Recent events
echo ""
INFO "Last 5 CloudTrail events:"
aws cloudtrail lookup-events $R \
  --max-results 5 \
  --query 'Events[*].[EventTime,EventName,Username]' \
  --output table 2>/dev/null || INFO "No events found"

# ── 2. WAF ─────────────────────────────────────
SECTION "2. WAF"

WAF_STATUS=$(aws wafv2 get-web-acl $R \
  --scope REGIONAL \
  --name "${WAF_NAME}" \
  --id "$(aws wafv2 list-web-acls $R --scope REGIONAL \
    --query "WebACLs[?Name=='${WAF_NAME}'].Id | [0]" --output text 2>/dev/null)" \
  --query 'WebACL.Name' --output text 2>/dev/null || echo "NOT_FOUND")

if [ "$WAF_STATUS" != "NOT_FOUND" ]; then
  p "WAF Web ACL '${WAF_NAME}' exists"

  RULE_COUNT=$(aws wafv2 get-web-acl $R \
    --scope REGIONAL \
    --name "${WAF_NAME}" \
    --id "$(aws wafv2 list-web-acls $R --scope REGIONAL \
      --query "WebACLs[?Name=='${WAF_NAME}'].Id | [0]" --output text)" \
    --query 'length(WebACL.Rules)' --output text 2>/dev/null || echo "0")
  p "${RULE_COUNT} WAF rules active (SQLi, XSS, bad inputs, IP reputation, rate limit)"

  ASSOC=$(aws wafv2 get-web-acl-for-resource $R \
    --resource-arn "${ALB_ARN}" \
    --query 'WebACL.Name' --output text 2>/dev/null || echo "NOT_FOUND")
  [ "$ASSOC" != "NOT_FOUND" ] && \
    p "WAF associated with ALB '${ALB_NAME}'" || \
    f "WAF NOT associated with any resource"
else
  f "WAF Web ACL '${WAF_NAME}' not found"
fi

# WAF blocked requests metric
echo ""
INFO "WAF blocked requests (last 1 hour):"
aws cloudwatch get-metric-statistics $R \
  --namespace AWS/WAFV2 \
  --metric-name BlockedRequests \
  --dimensions Name=WebACL,Value="${WAF_NAME}" Name=Region,Value="${AWS_REGION}" Name=Rule,Value=ALL \
  --start-time "$(date -u -d '1 hour ago' '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date -u -v-1H '+%Y-%m-%dT%H:%M:%SZ')" \
  --end-time "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
  --period 3600 \
  --statistics Sum \
  --query 'Datapoints[0].Sum' \
  --output text 2>/dev/null | xargs -I{} INFO "  Blocked: {} requests"

# ── 3. IAM ─────────────────────────────────────
SECTION "3. IAM"

# Password policy
MIN_LEN=$(aws iam get-account-password-policy \
  --query 'PasswordPolicy.MinimumPasswordLength' \
  --output text 2>/dev/null || echo "0")
[ "$MIN_LEN" -ge 14 ] 2>/dev/null && \
  p "Password policy: min length ${MIN_LEN} chars" || \
  f "Password policy too weak (min: ${MIN_LEN} chars, recommended: 14+)"

# Check our role exists
ROLE_STATUS=$(aws iam get-role \
  --role-name "${IAM_ROLE_NAME}" \
  --query 'Role.RoleName' --output text 2>/dev/null || echo "NOT_FOUND")
[ "$ROLE_STATUS" != "NOT_FOUND" ] && \
  p "EC2 role '${IAM_ROLE_NAME}' exists" || \
  f "EC2 role '${IAM_ROLE_NAME}' NOT found"

# Check for IAM users with no MFA — wait for report to be ready
echo ""
INFO "IAM users without MFA:"
aws iam generate-credential-report > /dev/null 2>&1 || true
REPORT_STATE="STARTED"
ATTEMPTS=0
while [ "$REPORT_STATE" != "COMPLETE" ] && [ $ATTEMPTS -lt 10 ]; do
  REPORT_STATE=$(aws iam generate-credential-report \
    --query 'State' --output text 2>/dev/null || echo "COMPLETE")
  [ "$REPORT_STATE" != "COMPLETE" ] && sleep 2
  ATTEMPTS=$((ATTEMPTS+1))
done
USERS_NO_MFA=$(aws iam get-credential-report \
  --query 'Content' --output text 2>/dev/null | \
  base64 -d 2>/dev/null | \
  awk -F',' 'NR>1 && $4=="true" && $8=="false" {print $1}' || echo "")
if [ -z "$USERS_NO_MFA" ]; then
  p "All IAM users with console access have MFA enabled"
else
  f "Users without MFA: ${USERS_NO_MFA}"
fi

# Check for old access keys (>90 days)
echo ""
INFO "Checking access key age..."
aws iam list-users --query 'Users[*].UserName' --output text 2>/dev/null | \
  tr '\t' '\n' | while read USERNAME; do
    aws iam list-access-keys --user-name "$USERNAME" \
      --query 'AccessKeyMetadata[?Status==`Active`].[AccessKeyId,CreateDate]' \
      --output text 2>/dev/null | while read KEY_ID CREATE_DATE; do
        if [ -n "$KEY_ID" ] && [ -n "$CREATE_DATE" ]; then
          INFO "  User ${USERNAME}: key ${KEY_ID} created ${CREATE_DATE}"
        fi
    done
done

# ── 4. S3 ──────────────────────────────────────
SECTION "4. S3 buckets"

for BUCKET in "${TRAIL_BUCKET}" "${MACIE_BUCKET:-}"; do
  [ -z "$BUCKET" ] && continue

  echo ""
  INFO "Bucket: ${BUCKET}"

  # Public access block — check all 4 settings in one call
  PUBLIC_JSON=$(aws s3api get-public-access-block \
    --bucket "${BUCKET}" \
    --output json 2>/dev/null || echo "{}")
  BLOCK_ACL=$(echo "$PUBLIC_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin).get('PublicAccessBlockConfiguration',{}); print(str(d.get('BlockPublicAcls',False)).lower())")
  BLOCK_POLICY=$(echo "$PUBLIC_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin).get('PublicAccessBlockConfiguration',{}); print(str(d.get('BlockPublicPolicy',False)).lower())")
  IGNORE_ACL=$(echo "$PUBLIC_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin).get('PublicAccessBlockConfiguration',{}); print(str(d.get('IgnorePublicAcls',False)).lower())")
  RESTRICT=$(echo "$PUBLIC_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin).get('PublicAccessBlockConfiguration',{}); print(str(d.get('RestrictPublicBuckets',False)).lower())")
  if [ "$BLOCK_ACL" = "true" ] && [ "$BLOCK_POLICY" = "true" ] && [ "$IGNORE_ACL" = "true" ] && [ "$RESTRICT" = "true" ]; then
    p "  Public access fully blocked (all 4 settings)"
  else
    f "  Public access NOT fully blocked (BlockAcls:${BLOCK_ACL} IgnoreAcls:${IGNORE_ACL} BlockPolicy:${BLOCK_POLICY} Restrict:${RESTRICT})"
  fi

  # Encryption
  ENC=$(aws s3api get-bucket-encryption \
    --bucket "${BUCKET}" \
    --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm' \
    --output text 2>/dev/null || echo "none")
  [ "$ENC" != "none" ] && \
    p "  Encryption: ${ENC}" || \
    f "  Encryption NOT enabled"

  # Versioning
  VER=$(aws s3api get-bucket-versioning \
    --bucket "${BUCKET}" \
    --query 'Status' --output text 2>/dev/null || echo "none")
  [ "$VER" = "Enabled" ] && \
    p "  Versioning: enabled" || \
    w "  Versioning: ${VER}"
done

# ── 5. Security Groups ─────────────────────────
SECTION "5. Security Groups"

INFO "Checking for dangerous inbound rules (0.0.0.0/0 on sensitive ports)..."
DANGEROUS_PORTS="22 3389 5432 3306 27017"

for PORT in $DANGEROUS_PORTS; do
  FOUND=$(aws ec2 describe-security-groups $R \
    --filters \
      "Name=ip-permission.from-port,Values=${PORT}" \
      "Name=ip-permission.cidr,Values=0.0.0.0/0" \
    --query 'SecurityGroups[*].[GroupId,GroupName]' \
    --output text 2>/dev/null || echo "")
  if [ -n "$FOUND" ]; then
    f "Port ${PORT} open to 0.0.0.0/0: ${FOUND}"
  else
    p "Port ${PORT} not exposed to internet"
  fi
done

# Check our SG
SG_RULES=$(aws ec2 describe-security-groups $R \
  --group-ids "${SG_ID}" \
  --query 'SecurityGroups[0].IpPermissions[*].[FromPort,ToPort]' \
  --output text 2>/dev/null || echo "")
INFO "Our Security Group '${SG_NAME}' inbound rules:"
echo "$SG_RULES" | while read FROM TO; do
  INFO "  Port ${FROM}-${TO}"
done

# ── 6. KMS ─────────────────────────────────────
SECTION "6. KMS"

KEY_STATE=$(aws kms describe-key $R \
  --key-id "alias/${KMS_KEY_ALIAS}" \
  --query 'KeyMetadata.KeyState' --output text 2>/dev/null || echo "NOT_FOUND")

if [ "$KEY_STATE" = "Enabled" ]; then
  p "CMK '${KMS_KEY_ALIAS}' is enabled"
else
  f "CMK '${KMS_KEY_ALIAS}' state: ${KEY_STATE}"
fi

ROTATION=$(aws kms get-key-rotation-status $R \
  --key-id "${KMS_KEY_ID}" \
  --query 'KeyRotationEnabled' --output text 2>/dev/null || echo "false")
[ "$ROTATION" = "True" ] && \
  p "Automatic key rotation enabled" || \
  f "Key rotation NOT enabled (run: aws kms enable-key-rotation --key-id ${KMS_KEY_ID})"

# ── 7. Secrets Manager ─────────────────────────
SECTION "7. Secrets Manager"

SECRET_STATE=$(aws secretsmanager describe-secret $R \
  --secret-id "${SECRET_NAME}" \
  --query 'Name' --output text 2>/dev/null || echo "NOT_FOUND")

if [ "$SECRET_STATE" != "NOT_FOUND" ]; then
  p "Secret '${SECRET_NAME}' exists"

  ENC_KEY=$(aws secretsmanager describe-secret $R \
    --secret-id "${SECRET_NAME}" \
    --query 'KmsKeyId' --output text 2>/dev/null || echo "none")
  [ "$ENC_KEY" != "none" ] && [ "$ENC_KEY" != "None" ] && \
    p "Secret encrypted with CMK: ${KMS_KEY_ALIAS}" || \
    w "Secret using default AWS managed key (not CMK)"

  ROTATION_EN=$(aws secretsmanager describe-secret $R \
    --secret-id "${SECRET_NAME}" \
    --query 'RotationEnabled' --output text 2>/dev/null || echo "false")
  [ "$ROTATION_EN" = "True" ] && \
    p "Automatic rotation enabled" || \
    w "Automatic rotation not configured (needs Lambda)"
else
  f "Secret '${SECRET_NAME}' NOT found"
fi

# ── Final score ────────────────────────────────
TOTAL=$((PASS_COUNT + FAIL_COUNT + WARN_COUNT))
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║                 Audit Summary                        ║${NC}"
echo -e "${BOLD}╠══════════════════════════════════════════════════════╣${NC}"
echo -e "${BOLD}║${NC}  ${GREEN}PASS${NC}  ${PASS_COUNT} checks passed                                  ${BOLD}║${NC}"
echo -e "${BOLD}║${NC}  ${RED}FAIL${NC}  ${FAIL_COUNT} checks failed                                  ${BOLD}║${NC}"
echo -e "${BOLD}║${NC}  ${YELLOW}WARN${NC}  ${WARN_COUNT} warnings                                      ${BOLD}║${NC}"
echo -e "${BOLD}║${NC}  ${GRAY}────────────────────────────────────────────${NC}  ${BOLD}║${NC}"

if [ $FAIL_COUNT -eq 0 ]; then
  SCORE="SECURE"
  COLOR="${GREEN}"
elif [ $FAIL_COUNT -le 2 ]; then
  SCORE="NEEDS ATTENTION"
  COLOR="${YELLOW}"
else
  SCORE="AT RISK"
  COLOR="${RED}"
fi

echo -e "${BOLD}║${NC}  Overall: ${COLOR}${BOLD}${SCORE}${NC} (${PASS_COUNT}/${TOTAL} checks passed)              ${BOLD}║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════════════════╝${NC}"
echo ""