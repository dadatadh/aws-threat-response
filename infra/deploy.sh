#!/usr/bin/env bash
# AWS CloudShell 에서 실행한다.
#   bash infra/deploy.sh            설치 또는 변경 (만들 것을 보여 주고 yes 를 입력해야 진행)
#   bash infra/deploy.sh destroy    모두 삭제 (상태 버킷만 남는다)
set -euo pipefail
export AWS_PAGER=""
ACTION="${1:-apply}"
REGION="ap-northeast-2"
cd "$(dirname "$0")"

case "$ACTION" in apply | destroy) ;; *) echo "사용법: bash infra/deploy.sh [apply|destroy]"; exit 1 ;; esac

echo "[1/4] 로그인 확인"
ARN=$(aws sts get-caller-identity --query Arn --output text)
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
echo "  ${ARN##*:} / 계정 ****${ACCOUNT: -4}"
case "$ARN" in *:root) echo "  루트로는 설치하지 않습니다. dh-admin 으로 로그인하세요."; exit 1 ;; esac

echo "[2/4] Terraform 준비"
if ! command -v terraform >/dev/null; then
  # HashiCorp 공식 저장소에서 설치한다 (서명 검증 포함). 홈 폴더 1GB 를 쓰지 않는다
  sudo dnf install -y -q dnf-plugins-core >/dev/null
  sudo dnf config-manager --add-repo https://rpm.releases.hashicorp.com/AmazonLinux/hashicorp.repo >/dev/null
  sudo dnf install -y -q terraform >/dev/null
fi
terraform version | head -1
export TF_DATA_DIR=/tmp/threat-response-tf # 내려받는 플러그인이 커서 홈 폴더 밖에 둔다
export TF_IN_AUTOMATION=1

echo "[3/4] 상태 버킷 준비"
BUCKET="threat-response-tfstate-${ACCOUNT}-apne2"
if ! aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
  aws s3api create-bucket --bucket "$BUCKET" --region "$REGION" \
    --create-bucket-configuration "LocationConstraint=$REGION" >/dev/null
  echo "  새로 만듦"
fi
aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-versioning --bucket "$BUCKET" --versioning-configuration Status=Enabled
aws s3api put-bucket-policy --bucket "$BUCKET" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{
  \"Sid\":\"DenyInsecureTransport\",\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"s3:*\",
  \"Resource\":[\"arn:aws:s3:::$BUCKET\",\"arn:aws:s3:::$BUCKET/*\"],
  \"Condition\":{\"Bool\":{\"aws:SecureTransport\":\"false\"}}}]}"

terraform init -input=false -reconfigure \
  -backend-config="bucket=$BUCKET" -backend-config="key=threat-response.tfstate" \
  -backend-config="region=$REGION" -backend-config="use_lockfile=true" >/tmp/threat-response-init.log 2>&1 ||
  { cat /tmp/threat-response-init.log; exit 1; }
terraform validate

echo "[4/4] $ACTION"
if [ -z "${TF_VAR_alert_email:-}" ]; then
  TF_VAR_alert_email=$(terraform output -raw alert_email 2>/dev/null || true)
  if [[ "$TF_VAR_alert_email" != *@* ]]; then
    read -r -p "  경보를 받을 이메일 주소: " TF_VAR_alert_email
  fi
fi
[[ "$TF_VAR_alert_email" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] || { echo "  이메일 형식이 아닙니다."; exit 1; }
export TF_VAR_alert_email
terraform "$ACTION"
