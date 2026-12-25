# 위험 행동 → CloudTrail → EventBridge → Lambda(규칙 판정) → SNS 이메일
#
# IAM 이벤트는 us-east-1, 로그인 이벤트는 AWS 의 로그인 리전에 기록된다.
# 그래서 그 리전들에도 규칙을 두고, 걸린 이벤트를 서울의 이벤트 버스로 모아 Lambda 하나로 처리한다.

terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.5"
    }
  }

  backend "s3" {} # 버킷 이름은 deploy.sh 가 넣는다 (계정 번호가 들어가므로 코드에 적지 않음)
}

variable "alert_email" {
  description = "경보를 받을 이메일 주소"
  type        = string
  sensitive   = true
}

variable "region" {
  description = "Lambda 와 SNS 를 두는 리전"
  type        = string
  default     = "ap-northeast-2"
}

provider "aws" {
  region = var.region

  default_tags {
    tags = { project = "aws-threat-response" }
  }
}

data "aws_caller_identity" "me" {}

locals {
  name  = "threat-response"
  watch = jsondecode(file("${path.module}/../src/threat_response/watch.json"))

  # 서울을 뺀 나머지 리전은 서울로 이벤트를 보낸다
  forward_regions = toset([for r in local.watch.signin_regions : r if r != var.region])
  central_bus_arn = "arn:aws:events:${var.region}:${data.aws_caller_identity.me.account_id}:event-bus/default"

  event_pattern = jsonencode({
    source = ["aws.signin", "aws.iam", "aws.cloudtrail", "aws.ec2"]
    detail = { eventName = local.watch.event_names }
  })
}

# ---------- 이메일 ----------

resource "aws_sns_topic" "alerts" {
  name = "${local.name}-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ---------- 판정 (Lambda) ----------

data "archive_file" "code" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/build/lambda.zip"
  excludes    = ["**/__pycache__/**", "**/*.egg-info/**"]
}

resource "aws_cloudwatch_log_group" "detector" {
  name              = "/aws/lambda/${local.name}-detector"
  retention_in_days = 90
}

resource "aws_iam_role" "detector" {
  name = "${local.name}-detector"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# 최소 권한: 자기 로그 쓰기와 경보 토픽 발행만 허용한다
resource "aws_iam_role_policy" "detector" {
  name = "log-and-publish"
  role = aws_iam_role.detector.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.detector.arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.alerts.arn
      }
    ]
  })
}

resource "aws_lambda_function" "detector" {
  function_name    = "${local.name}-detector"
  role             = aws_iam_role.detector.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "threat_response.handler.handler"
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256
  timeout          = 15
  memory_size      = 128

  environment {
    variables = { ALERT_TOPIC_ARN = aws_sns_topic.alerts.arn }
  }

  depends_on = [aws_cloudwatch_log_group.detector, aws_iam_role_policy.detector]
}

# ---------- 서울 리전 규칙: 서울 이벤트와 다른 리전에서 모인 이벤트를 Lambda 로 ----------

resource "aws_cloudwatch_event_rule" "detect" {
  name          = "${local.name}-detect"
  description   = "위험 행동 후보 이벤트를 탐지 Lambda 로 전달"
  event_pattern = local.event_pattern
}

resource "aws_cloudwatch_event_target" "detector" {
  rule = aws_cloudwatch_event_rule.detect.name
  arn  = aws_lambda_function.detector.arn
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.detector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.detect.arn
}

# ---------- 다른 리전 규칙: 걸린 이벤트를 서울 이벤트 버스로 ----------

resource "aws_iam_role" "forwarder" {
  name = "${local.name}-forwarder"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "forwarder" {
  name = "put-events-to-central-bus"
  role = aws_iam_role.forwarder.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "events:PutEvents"
      Resource = local.central_bus_arn
    }]
  })
}

resource "aws_cloudwatch_event_rule" "forward" {
  for_each      = local.forward_regions
  region        = each.value
  name          = "${local.name}-forward"
  description   = "위험 행동 후보 이벤트를 서울로 전달"
  event_pattern = local.event_pattern
}

resource "aws_cloudwatch_event_target" "forward" {
  for_each = local.forward_regions
  region   = each.value
  rule     = aws_cloudwatch_event_rule.forward[each.value].name
  arn      = local.central_bus_arn
  role_arn = aws_iam_role.forwarder.arn
}

# ---------- 탐지기 자체가 고장 나면 알려 준다 ----------

resource "aws_cloudwatch_metric_alarm" "detector_errors" {
  alarm_name          = "${local.name}-detector-errors"
  alarm_description   = "Threat detector Lambda failed. Alerts may be missing."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.detector.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

output "watched_regions" {
  description = "감시하는 리전"
  value       = sort(concat([var.region], tolist(local.forward_regions)))
}

output "alert_email" {
  description = "경보를 받는 이메일 (다시 배포할 때 deploy.sh 가 읽는다)"
  value       = var.alert_email
  sensitive   = true
}
