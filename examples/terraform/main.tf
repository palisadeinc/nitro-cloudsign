terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.region
}

locals {
  tags = { Name = var.name, Application = "CloudSign" }
  policy_inputs = {
    administrator = var.administrator_arn
    provisioner   = var.provisioner_arn
    instance_role = aws_iam_role.signer.arn
    certificates  = [for value in var.certificate_pcr8 : lower(value)]
    strict_measurements = var.strict_measurements == null ? null : [
      lower(var.strict_measurements.pcr0),
      lower(var.strict_measurements.pcr1),
      lower(var.strict_measurements.pcr2),
    ]
  }
  policy = templatefile("${path.module}/../../internal/keypolicy/policy.json.tftpl", {
    administrator = local.policy_inputs.administrator
    provisioner   = local.policy_inputs.provisioner
    instance_role = local.policy_inputs.instance_role
    certificates  = jsonencode(local.policy_inputs.certificates)
    pcr3          = lower(var.instance_role_pcr3)
    strict_mode   = local.policy_inputs.strict_measurements != null
    pcr0          = try(local.policy_inputs.strict_measurements[0], "")
    pcr1          = try(local.policy_inputs.strict_measurements[1], "")
    pcr2          = try(local.policy_inputs.strict_measurements[2], "")
  })
}

resource "aws_iam_role" "signer" {
  name = var.name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.tags
}

resource "aws_iam_role_policy" "preflight" {
  name = "cloudsign-preflight"
  role = aws_iam_role.signer.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ec2:DescribeInstances", "ec2:DescribeInstanceTypes"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_instance_profile" "signer" {
  name = var.name
  role = aws_iam_role.signer.name
  tags = local.tags
}

check "separate_key_administrator" {
  assert {
    condition     = lower(var.administrator_arn) != lower(var.provisioner_arn)
    error_message = "The key administrator and provisioner are the same principal. Sealing and key administration are not separately attributable or revocable."
  }
}

resource "aws_kms_key" "signer" {
  description              = var.key_description
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
  key_usage                = "ENCRYPT_DECRYPT"
  multi_region             = false
  deletion_window_in_days  = 30
  policy                   = local.policy
  tags                     = local.tags

  # The AWS provider retries CreateKey on an invalid-principal policy error
  # while the role ARN propagates to KMS. Keep the role reference in the policy.
  lifecycle {
    precondition {
      condition = !contains([
        lower(var.administrator_arn),
        lower(var.provisioner_arn),
      ], lower(aws_iam_role.signer.arn))
      error_message = "The instance role must differ from both the key administrator and the provisioner."
    }
  }
}

resource "aws_instance" "signer" {
  ami                         = var.ami_id
  instance_type               = var.instance_type
  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = var.security_group_ids
  associate_public_ip_address = false
  iam_instance_profile        = aws_iam_instance_profile.signer.name

  enclave_options {
    enabled = true
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 2
  }

  root_block_device {
    encrypted = true
  }

  tags = local.tags
}

resource "aws_cloudwatch_event_rule" "key_changes" {
  name        = "${var.name}-kms"
  description = "CloudSign key policy, grant, disable and deletion events"
  event_pattern = jsonencode({
    source      = ["aws.kms"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["kms.amazonaws.com"]
      eventName   = ["PutKeyPolicy", "CreateGrant", "DisableKey", "ScheduleKeyDeletion"]
      errorCode   = [{ exists = false }]
      resources   = { ARN = [aws_kms_key.signer.arn] }
    }
  })
  tags = local.tags
}

resource "aws_sns_topic" "key_changes" {
  name = "${var.name}-kms"
  tags = local.tags
}

resource "aws_sns_topic_policy" "key_changes" {
  arn = aws_sns_topic.key_changes.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.key_changes.arn
      Condition = { ArnEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.key_changes.arn } }
    }]
  })
}

resource "aws_sns_topic_subscription" "key_changes" {
  topic_arn = aws_sns_topic.key_changes.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_event_target" "key_changes" {
  rule       = aws_cloudwatch_event_rule.key_changes.name
  arn        = aws_sns_topic.key_changes.arn
  depends_on = [aws_sns_topic_policy.key_changes]
}

output "key_arn" {
  value = aws_kms_key.signer.arn
}

output "instance_role_arn" {
  value = aws_iam_role.signer.arn
}

output "instance_id" {
  value = aws_instance.signer.id
}

output "policy_inputs" {
  description = "JSON input for cloudsignctl policy and device verify."
  value       = jsonencode(local.policy_inputs)
}
