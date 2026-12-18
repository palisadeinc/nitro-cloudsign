mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::123456789012:role/signer"
    }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = {
      arn = "arn:aws:events:eu-west-2:123456789012:rule/signer-kms"
    }
  }
  mock_resource "aws_sns_topic" {
    defaults = {
      arn = "arn:aws:sns:eu-west-2:123456789012:signer-kms"
    }
  }
  mock_resource "aws_kms_key" {
    defaults = {
      arn = "arn:aws:kms:eu-west-2:123456789012:key/12345678-1234-1234-1234-123456789012"
    }
  }
}

variables {
  region             = "eu-west-2"
  name               = "signer"
  administrator_arn  = "arn:aws:iam::123456789012:role/administrator"
  provisioner_arn    = "arn:aws:iam::123456789012:role/provisioner"
  instance_role_pcr3 = "1388338fc89b93e05ddcb26d9958c01f732f45e0d12d725568783904a78366ebaa5df218d099774ad5ef69dda63c89e0"
  certificate_pcr8   = [join("", [for i in range(48) : "ab"])]
  ami_id             = "ami-0123456789abcdef0"
  subnet_id          = "subnet-0123456789abcdef0"
  security_group_ids = ["sg-0123456789abcdef0"]
  alert_email        = "alerts@example.com"
}

run "example" {
  command = apply

  assert {
    condition     = aws_instance.signer.enclave_options[0].enabled && aws_instance.signer.metadata_options[0].http_tokens == "required" && aws_instance.signer.metadata_options[0].http_put_response_hop_limit == 2
    error_message = "The signer must enable Nitro Enclaves and require IMDSv2 at hop limit 2."
  }

  assert {
    condition     = aws_kms_key.signer.deletion_window_in_days == 30
    error_message = "Allow 30 days to cancel accidental key deletion."
  }

  assert {
    condition = jsondecode(output.policy_inputs) == {
      administrator       = var.administrator_arn
      provisioner         = var.provisioner_arn
      instance_role       = aws_iam_role.signer.arn
      certificates        = [lower(var.certificate_pcr8[0])]
      strict_measurements = null
    }
    error_message = "The CLI must receive the same principals and certificates as the key policy."
  }

  assert {
    condition     = !aws_kms_key.signer.multi_region && !strcontains(aws_kms_key.signer.policy, "RequirePCR0")
    error_message = "The default is one single-Region key with strict mode off."
  }

  assert {
    condition     = jsondecode(aws_sns_topic_policy.key_changes.policy).Statement[0].Condition.ArnEquals["aws:SourceArn"] == aws_cloudwatch_event_rule.key_changes.arn
    error_message = "Only the signer key alert rule may publish through EventBridge."
  }

  assert {
    condition     = toset(jsondecode(aws_cloudwatch_event_rule.key_changes.event_pattern).detail.eventName) == toset(["PutKeyPolicy", "CreateGrant", "DisableKey", "ScheduleKeyDeletion"])
    error_message = "The rule must notify on policy edits, grants, disabling and scheduled deletion."
  }
}

run "strict" {
  command = plan
  variables {
    strict_measurements = {
      pcr0 = join("", [for i in range(48) : "01"])
      pcr1 = join("", [for i in range(48) : "02"])
      pcr2 = join("", [for i in range(48) : "03"])
    }
  }
  assert {
    condition     = jsondecode(output.policy_inputs).strict_measurements == [var.strict_measurements.pcr0, var.strict_measurements.pcr1, var.strict_measurements.pcr2]
    error_message = "The CLI must receive strict measurements in PCR order."
  }

  assert {
    condition     = alltrue([for pcr in ["RequirePCR0", "RequirePCR1", "RequirePCR2"] : strcontains(aws_kms_key.signer.policy, pcr)])
    error_message = "Strict mode must add a deny for each exact measurement."
  }
}

run "reject_empty_certificate_list" {
  command = plan
  variables {
    certificate_pcr8 = []
  }
  expect_failures = [var.certificate_pcr8]
}

run "reject_zero_certificate" {
  command = plan
  variables {
    certificate_pcr8 = [join("", [for i in range(96) : "0"])]
  }
  expect_failures = [var.certificate_pcr8]
}

run "shared_key_administrator" {
  command = plan
  variables {
    provisioner_arn = var.administrator_arn
  }
  expect_failures = [check.separate_key_administrator]
}

run "shared_key_administrator_case_variant" {
  command = plan
  variables {
    administrator_arn = replace(var.administrator_arn, "administrator", "ADMINISTRATOR")
    provisioner_arn   = replace(var.administrator_arn, "administrator", "Administrator")
  }
  expect_failures = [check.separate_key_administrator]
}

run "reject_instance_as_administrator" {
  command = plan
  variables {
    administrator_arn = run.example.instance_role_arn
  }
  expect_failures = [aws_kms_key.signer]
}

run "reject_instance_as_provisioner" {
  command = plan
  variables {
    provisioner_arn = run.example.instance_role_arn
  }
  expect_failures = [aws_kms_key.signer]
}
