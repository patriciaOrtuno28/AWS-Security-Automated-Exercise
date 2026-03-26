#!/bin/bash
set -e

# ─────────────────────────────────────────────
#  02-setup-vpc-security.sh
#  Configura la red y seguridad de red:
#    1. VPC + subnet publica
#    2. Internet Gateway + Route Table
#    3. Security Group (firewall nivel instancia)
#    4. NACL (firewall nivel subnet)
#    5. VPC Flow Logs → CloudWatch
#
#  Uso:
#    chmod +x 02-setup-vpc-security.sh
#    ./02-setup-vpc-security.sh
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

# Short alias used everywhere — guarantees correct region regardless of CLI default
R="--region ${AWS_REGION}"

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║      02 — VPC security setup             ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_info "VPC CIDR    : ${VPC_CIDR}"
log_info "Subnet CIDR : ${SUBNET_CIDR}"
log_info "AZ          : ${AZ}"
log_info "Region      : ${AWS_REGION}"

AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text $R)

# ── 1. VPC ────────────────────────────────────
log_step "1/5 — Creating VPC..."

EXISTING_VPC=$(aws ec2 describe-vpcs $R \
  --filters "Name=tag:Name,Values=${VPC_NAME}" \
  --query 'Vpcs[0].VpcId' --output text 2>/dev/null | grep -v "None" || echo "")

if [ -n "$EXISTING_VPC" ]; then
  VPC_ID="$EXISTING_VPC"
  log_warn "VPC already exists: ${VPC_ID}"
else
  VPC_ID=$(aws ec2 create-vpc $R \
    --cidr-block "${VPC_CIDR}" \
    --query 'Vpc.VpcId' --output text)
  aws ec2 create-tags $R \
    --resources "${VPC_ID}" \
    --tags Key=Name,Value="${VPC_NAME}" Key=Project,Value="${PROJECT_NAME}"
  aws ec2 modify-vpc-attribute $R \
    --vpc-id "${VPC_ID}" --enable-dns-hostnames
  log_success "VPC created: ${VPC_ID}"
fi

grep -q "^VPC_ID=" "$CONF_FILE" && \
  sed -i "s/^VPC_ID=.*/VPC_ID=\"${VPC_ID}\"/" "$CONF_FILE" || \
  echo "VPC_ID=\"${VPC_ID}\"" >> "$CONF_FILE"

# ── 2. Subnet ─────────────────────────────────
log_step "2/5 — Creating public subnet..."

EXISTING_SUBNET=$(aws ec2 describe-subnets $R \
  --filters "Name=tag:Name,Values=${SUBNET_NAME}" \
  --query 'Subnets[0].SubnetId' --output text 2>/dev/null | grep -v "None" || echo "")

if [ -n "$EXISTING_SUBNET" ]; then
  SUBNET_ID="$EXISTING_SUBNET"
  log_warn "Subnet already exists: ${SUBNET_ID}"
else
  SUBNET_ID=$(aws ec2 create-subnet $R \
    --vpc-id "${VPC_ID}" \
    --cidr-block "${SUBNET_CIDR}" \
    --availability-zone "${AZ}" \
    --query 'Subnet.SubnetId' --output text)
  aws ec2 create-tags $R \
    --resources "${SUBNET_ID}" \
    --tags Key=Name,Value="${SUBNET_NAME}" Key=Project,Value="${PROJECT_NAME}"
  aws ec2 modify-subnet-attribute $R \
    --subnet-id "${SUBNET_ID}" --map-public-ip-on-launch
  log_success "Subnet created: ${SUBNET_ID} (${AZ})"
fi

grep -q "^SUBNET_ID=" "$CONF_FILE" && \
  sed -i "s/^SUBNET_ID=.*/SUBNET_ID=\"${SUBNET_ID}\"/" "$CONF_FILE" || \
  echo "SUBNET_ID=\"${SUBNET_ID}\"" >> "$CONF_FILE"

# IGW
EXISTING_IGW=$(aws ec2 describe-internet-gateways $R \
  --filters "Name=tag:Name,Values=${VPC_NAME}-igw" \
  --query 'InternetGateways[0].InternetGatewayId' --output text 2>/dev/null | grep -v "None" || echo "")

if [ -n "$EXISTING_IGW" ]; then
  IGW_ID="$EXISTING_IGW"
  log_warn "IGW already exists: ${IGW_ID}"
else
  IGW_ID=$(aws ec2 create-internet-gateway $R \
    --query 'InternetGateway.InternetGatewayId' --output text)
  aws ec2 create-tags $R --resources "${IGW_ID}" \
    --tags Key=Name,Value="${VPC_NAME}-igw" Key=Project,Value="${PROJECT_NAME}"
  aws ec2 attach-internet-gateway $R \
    --internet-gateway-id "${IGW_ID}" --vpc-id "${VPC_ID}"
  log_success "IGW created and attached: ${IGW_ID}"
fi

# Route table
RTB_ID=$(aws ec2 describe-route-tables $R \
  --filters "Name=vpc-id,Values=${VPC_ID}" "Name=tag:Name,Values=${VPC_NAME}-rtb" \
  --query 'RouteTables[0].RouteTableId' --output text 2>/dev/null | grep -v "None" || echo "")

if [ -z "$RTB_ID" ]; then
  RTB_ID=$(aws ec2 create-route-table $R \
    --vpc-id "${VPC_ID}" --query 'RouteTable.RouteTableId' --output text)
  aws ec2 create-tags $R --resources "${RTB_ID}" \
    --tags Key=Name,Value="${VPC_NAME}-rtb" Key=Project,Value="${PROJECT_NAME}"
  aws ec2 create-route $R \
    --route-table-id "${RTB_ID}" \
    --destination-cidr-block "0.0.0.0/0" --gateway-id "${IGW_ID}"
  aws ec2 associate-route-table $R \
    --route-table-id "${RTB_ID}" --subnet-id "${SUBNET_ID}"
  log_success "Route table created: ${RTB_ID} (0.0.0.0/0 → IGW)"
else
  log_warn "Route table already exists: ${RTB_ID}"
fi

# ── 3. Security Group ─────────────────────────
log_step "3/5 — Creating Security Group..."

EXISTING_SG=$(aws ec2 describe-security-groups $R \
  --filters "Name=tag:Name,Values=${SG_NAME}" "Name=vpc-id,Values=${VPC_ID}" \
  --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null | grep -v "None" || echo "")

if [ -n "$EXISTING_SG" ]; then
  SG_ID="$EXISTING_SG"
  log_warn "Security Group already exists: ${SG_ID}"
else
  SG_ID=$(aws ec2 create-security-group $R \
    --group-name "${SG_NAME}" \
    --description "Security group for ${PROJECT_NAME} - HTTP HTTPS inbound only" \
    --vpc-id "${VPC_ID}" --query 'GroupId' --output text)
  aws ec2 create-tags $R --resources "${SG_ID}" \
    --tags Key=Name,Value="${SG_NAME}" Key=Project,Value="${PROJECT_NAME}"

  aws ec2 authorize-security-group-ingress $R \
    --group-id "${SG_ID}" --protocol tcp --port 80 --cidr 0.0.0.0/0
  log_info "  Inbound: TCP 80 (HTTP)"

  aws ec2 authorize-security-group-ingress $R \
    --group-id "${SG_ID}" --protocol tcp --port 443 --cidr 0.0.0.0/0
  log_info "  Inbound: TCP 443 (HTTPS)"

  aws ec2 authorize-security-group-ingress $R \
    --group-id "${SG_ID}" --protocol tcp --port 3000 --cidr 0.0.0.0/0
  log_info "  Inbound: TCP 3000 (Node.js app)"

  aws ec2 revoke-security-group-egress $R \
    --group-id "${SG_ID}" --protocol -1 --port all --cidr 0.0.0.0/0 2>/dev/null || true
  aws ec2 authorize-security-group-egress $R \
    --group-id "${SG_ID}" --protocol tcp --port 443 --cidr 0.0.0.0/0
  log_info "  Outbound: TCP 443 (AWS API calls)"
  aws ec2 authorize-security-group-egress $R \
    --group-id "${SG_ID}" --protocol tcp --port 3000 --cidr 0.0.0.0/0
  log_info "  Outbound: TCP 3000 (health check return traffic)"

  log_success "Security Group created: ${SG_ID}"
fi

grep -q "^SG_ID=" "$CONF_FILE" && \
  sed -i "s/^SG_ID=.*/SG_ID=\"${SG_ID}\"/" "$CONF_FILE" || \
  echo "SG_ID=\"${SG_ID}\"" >> "$CONF_FILE"

# ── 4. NACL ───────────────────────────────────
log_step "4/5 — Creating NACL..."

EXISTING_NACL=$(aws ec2 describe-network-acls $R \
  --filters "Name=tag:Name,Values=${NACL_NAME}" "Name=vpc-id,Values=${VPC_ID}" \
  --query 'NetworkAcls[0].NetworkAclId' --output text 2>/dev/null | grep -v "None" || echo "")

if [ -n "$EXISTING_NACL" ]; then
  NACL_ID="$EXISTING_NACL"
  log_warn "NACL already exists: ${NACL_ID}"
else
  NACL_ID=$(aws ec2 create-network-acl $R \
    --vpc-id "${VPC_ID}" --query 'NetworkAcl.NetworkAclId' --output text)
  aws ec2 create-tags $R --resources "${NACL_ID}" \
    --tags Key=Name,Value="${NACL_NAME}" Key=Project,Value="${PROJECT_NAME}"

  aws ec2 create-network-acl-entry $R --network-acl-id "${NACL_ID}" \
    --rule-number 100 --protocol tcp --rule-action allow \
    --ingress --cidr-block 0.0.0.0/0 --port-range From=80,To=80
  log_info "  Inbound  100: ALLOW TCP 80"

  aws ec2 create-network-acl-entry $R --network-acl-id "${NACL_ID}" \
    --rule-number 110 --protocol tcp --rule-action allow \
    --ingress --cidr-block 0.0.0.0/0 --port-range From=443,To=443
  log_info "  Inbound  110: ALLOW TCP 443"

  aws ec2 create-network-acl-entry $R --network-acl-id "${NACL_ID}" \
    --rule-number 120 --protocol tcp --rule-action allow \
    --ingress --cidr-block 0.0.0.0/0 --port-range From=3000,To=3000
  log_info "  Inbound  120: ALLOW TCP 3000"

  aws ec2 create-network-acl-entry $R --network-acl-id "${NACL_ID}" \
    --rule-number 130 --protocol tcp --rule-action allow \
    --ingress --cidr-block 0.0.0.0/0 --port-range From=1024,To=65535
  log_info "  Inbound  130: ALLOW TCP 1024-65535 (ephemeral — stateless return traffic)"

  aws ec2 create-network-acl-entry $R --network-acl-id "${NACL_ID}" \
    --rule-number 200 --protocol -1 --rule-action deny \
    --ingress --cidr-block 0.0.0.0/0
  log_info "  Inbound  200: DENY all"

  aws ec2 create-network-acl-entry $R --network-acl-id "${NACL_ID}" \
    --rule-number 100 --protocol tcp --rule-action allow \
    --egress --cidr-block 0.0.0.0/0 --port-range From=1024,To=65535
  log_info "  Outbound 100: ALLOW TCP 1024-65535 (ephemeral responses)"

  aws ec2 create-network-acl-entry $R --network-acl-id "${NACL_ID}" \
    --rule-number 110 --protocol tcp --rule-action allow \
    --egress --cidr-block 0.0.0.0/0 --port-range From=443,To=443
  log_info "  Outbound 110: ALLOW TCP 443"

  aws ec2 create-network-acl-entry $R --network-acl-id "${NACL_ID}" \
    --rule-number 200 --protocol -1 --rule-action deny \
    --egress --cidr-block 0.0.0.0/0
  log_info "  Outbound 200: DENY all"

  ASSOC_ID=$(aws ec2 describe-network-acls $R \
    --filters "Name=association.subnet-id,Values=${SUBNET_ID}" \
    --query 'NetworkAcls[0].Associations[0].NetworkAclAssociationId' --output text)
  aws ec2 replace-network-acl-association $R \
    --network-acl-id "${NACL_ID}" --association-id "${ASSOC_ID}"
  log_success "NACL created and associated with subnet: ${NACL_ID}"
fi

grep -q "^NACL_ID=" "$CONF_FILE" && \
  sed -i "s/^NACL_ID=.*/NACL_ID=\"${NACL_ID}\"/" "$CONF_FILE" || \
  echo "NACL_ID=\"${NACL_ID}\"" >> "$CONF_FILE"

# ── 5. VPC Flow Logs ──────────────────────────
log_step "5/5 — Enabling VPC Flow Logs..."
 
LOG_GROUP_NAME="${FLOW_LOG_GROUP}"
aws logs create-log-group $R \
  --log-group-name "$LOG_GROUP_NAME" 2>/dev/null && \
  log_success "CloudWatch log group: ${FLOW_LOG_GROUP}" || \
  log_warn "Log group already exists."
 
aws logs put-retention-policy $R \
  --log-group-name "$LOG_GROUP_NAME" \
  --retention-in-days 7 2>/dev/null || true
 
FLOW_ROLE_NAME="${PROJECT_NAME}-flow-logs-role"
EXISTING_FLOW_ROLE=$(aws iam get-role \
  --role-name "${FLOW_ROLE_NAME}" \
  --query 'Role.RoleName' --output text 2>/dev/null || echo "NOT_FOUND")
 
if [ "$EXISTING_FLOW_ROLE" = "NOT_FOUND" ]; then
  FLOW_TRUST='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"vpc-flow-logs.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
  aws iam create-role \
    --role-name "${FLOW_ROLE_NAME}" \
    --assume-role-policy-document "${FLOW_TRUST}" --output table
  FLOW_POLICY='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["logs:CreateLogStream","logs:PutLogEvents","logs:DescribeLogGroups","logs:DescribeLogStreams"],"Resource":"*"}]}'
  aws iam put-role-policy \
    --role-name "${FLOW_ROLE_NAME}" \
    --policy-name "flow-logs-cloudwatch" \
    --policy-document "${FLOW_POLICY}"
  log_success "Flow logs IAM role created: ${FLOW_ROLE_NAME}"
  sleep 10
else
  log_warn "Flow logs IAM role already exists."
fi
 
FLOW_ROLE_ARN=$(aws iam get-role \
  --role-name "${FLOW_ROLE_NAME}" \
  --query 'Role.Arn' --output text)
 
EXISTING_FL=$(aws ec2 describe-flow-logs $R \
  --filter "Name=resource-id,Values=${VPC_ID}" \
  --query 'FlowLogs[0].FlowLogId' --output text 2>/dev/null | grep -v "None" || echo "")
 
if [ -n "$EXISTING_FL" ]; then
  log_warn "Flow logs already enabled: ${EXISTING_FL}"
else
  FL_ID=$(aws ec2 create-flow-logs $R \
    --resource-ids "${VPC_ID}" \
    --resource-type VPC \
    --traffic-type ALL \
    --log-group-name "$LOG_GROUP_NAME" \
    --deliver-logs-permission-arn "${FLOW_ROLE_ARN}" \
    --query 'FlowLogIds[0]' --output text)
  log_success "Flow Logs enabled: ${FL_ID}"
  log_info "  Destination: CloudWatch → ${FLOW_LOG_GROUP}"
  log_info "  Traffic    : ALL (accepted + rejected)"
fi

# ── Summary ───────────────────────────────────
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║  02 — VPC security setup completed       ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${NC}"
echo ""
log_success "VPC         : ${VPC_ID} (${VPC_CIDR})"
log_success "Subnet      : ${SUBNET_ID} (${SUBNET_CIDR} / ${AZ})"
log_success "IGW         : ${IGW_ID}"
log_success "Route table : ${RTB_ID}"
log_success "Sec. Group  : ${SG_ID}"
log_success "NACL        : ${NACL_ID}"
log_success "Flow Logs   : ${FLOW_LOG_GROUP}"
echo ""
echo -e "${CYAN}${BOLD}── How to verify in the AWS Console ────────────────${NC}"
echo ""
echo -e "  ${BOLD}1. VPC${NC}"
echo -e "     VPC → Your VPCs → search '${VPC_NAME}'"
echo -e "     ${YELLOW}→ State: Available · CIDR: ${VPC_CIDR} · DNS hostnames: enabled${NC}"
echo ""
echo -e "  ${BOLD}2. Subnet${NC}"
echo -e "     VPC → Subnets → search '${SUBNET_NAME}'"
echo -e "     ${YELLOW}→ CIDR: ${SUBNET_CIDR} · AZ: ${AZ} · Auto-assign public IP: Yes${NC}"
echo ""
echo -e "  ${BOLD}3. Internet Gateway${NC}"
echo -e "     VPC → Internet Gateways → search '${VPC_NAME}-igw'"
echo -e "     ${YELLOW}→ State: Attached · VPC: ${VPC_ID}${NC}"
echo ""
echo -e "  ${BOLD}4. Security Group${NC}"
echo -e "     EC2 → Security Groups → search '${SG_NAME}'"
echo -e "     ${YELLOW}→ Inbound: TCP 80, 443, 3000 · Outbound: TCP 443 only${NC}"
echo ""
echo -e "  ${BOLD}5. NACL${NC}"
echo -e "     VPC → Network ACLs → search '${NACL_NAME}'"
echo -e "     ${YELLOW}→ Inbound: 100/110/120/130 ALLOW · 200 DENY${NC}"
echo -e "     ${YELLOW}→ Outbound: 100/110 ALLOW · 200 DENY${NC}"
echo ""
echo -e "  ${BOLD}6. Flow Logs${NC}"
echo -e "     VPC → Your VPCs → ${VPC_ID} → Flow logs tab"
echo -e "     ${YELLOW}→ Status: Active · Destination: ${FLOW_LOG_GROUP}${NC}"
echo ""