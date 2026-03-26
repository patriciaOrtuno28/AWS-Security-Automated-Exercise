#!/bin/bash
# ─────────────────────────────────────────────
#  user-data.sh
#  Runs once on first boot. Installs Node.js,
#  copies the app from S3 (uploaded by the
#  deploy script), installs dependencies
#  and starts the systemd service.
# ─────────────────────────────────────────────

set -e

# Install Node.js
yum update -y
yum install -y nodejs npm aws-cli

# Copy app files from S3 (uploaded by 10-waf-simulation.sh)
mkdir -p /opt/app
aws s3 cp s3://{{S3_BUCKET}}/ec2/app/index.js /opt/app/index.js --region {{AWS_REGION}}
aws s3 cp s3://{{S3_BUCKET}}/ec2/app/package.json /opt/app/package.json --region {{AWS_REGION}}
aws s3 cp s3://{{S3_BUCKET}}/ec2/app.service /etc/systemd/system/app.service --region {{AWS_REGION}}

# Install dependencies
cd /opt/app && npm install --production

# Enable and start service
systemctl daemon-reload
systemctl enable app
systemctl start app