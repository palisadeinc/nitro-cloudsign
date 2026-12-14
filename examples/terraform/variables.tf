variable "region" {
  description = "AWS Region for the signer, KMS key and alerts."
  type        = string
}

variable "name" {
  description = "A unique name for this signer's resources and pathless IAM role."
  type        = string
  validation {
    condition     = can(regex("^[a-zA-Z0-9_-]{1,50}$", var.name))
    error_message = "Use 1 to 50 letters, digits, hyphens or underscores."
  }
}

variable "key_description" {
  description = "Description identifying the dedicated signer key in KMS."
  type        = string
  default     = "CloudSign Nitro signer"
}

variable "administrator_arn" {
  description = "Role that applies this example and administers the KMS key."
  type        = string
  validation {
    condition     = can(regex("^arn:(aws|aws-us-gov|aws-cn):iam::[0-9]{12}:role/[a-zA-Z0-9_+=,.@-]+(/[a-zA-Z0-9_+=,.@-]+)*$", var.administrator_arn))
    error_message = "Supply an IAM role ARN for the key administrator."
  }
}

variable "provisioner_arn" {
  description = "IAM role or user that seals the signer configuration."
  type        = string
  validation {
    condition     = can(regex("^arn:(aws|aws-us-gov|aws-cn):iam::[0-9]{12}:(role|user)/[a-zA-Z0-9_+=,.@-]+(/[a-zA-Z0-9_+=,.@-]+)*$", var.provisioner_arn))
    error_message = "Supply an IAM role or user ARN for the provisioner."
  }
}

variable "instance_role_pcr3" {
  description = "SHA-384 of 48 zero bytes followed by the full ARN of the instance role created by this example."
  type        = string
  validation {
    condition     = can(regex("^[a-fA-F0-9]{96}$", var.instance_role_pcr3)) && var.instance_role_pcr3 != join("", [for i in range(96) : "0"])
    error_message = "Provide a nonzero PCR3 measurement as 96 hex digits."
  }
}

variable "certificate_pcr8" {
  description = "Approved release signing certificate measurements, including both during an overlap."
  type        = list(string)
  validation {
    condition = length(var.certificate_pcr8) > 0 && alltrue([
      for value in var.certificate_pcr8 : can(regex("^[a-fA-F0-9]{96}$", value)) && value != join("", [for i in range(96) : "0"])
    ])
    error_message = "Provide at least one nonzero PCR8 measurement as 96 hex digits."
  }
}

variable "strict_measurements" {
  description = "Optional exact image measurements. Omit to pin only the certificate and instance role."
  type        = object({ pcr0 = string, pcr1 = string, pcr2 = string })
  default     = null
  validation {
    condition = var.strict_measurements == null ? true : alltrue([
      for value in values(var.strict_measurements) : can(regex("^[a-fA-F0-9]{96}$", value)) && value != join("", [for i in range(96) : "0"])
    ])
    error_message = "Each strict measurement must be nonzero and have 96 hex digits."
  }
}

variable "ami_id" {
  description = "Amazon Linux 2023 AMI for the host architecture."
  type        = string
}

variable "instance_type" {
  description = "Enclave-capable EC2 type. Examples are c6i.xlarge and c7g.xlarge."
  type        = string
  default     = "c6i.xlarge"
}

variable "subnet_id" {
  description = "Private subnet with routes to the required destinations."
  type        = string
}

variable "security_group_ids" {
  description = "Existing security groups for the signer. Use no public ingress."
  type        = list(string)
  validation {
    condition     = length(var.security_group_ids) > 0
    error_message = "Supply an explicit security group."
  }
}

variable "alert_email" {
  description = "Recipient for key policy, grant, disable and deletion notifications. Confirm the SNS subscription after apply."
  type        = string
}
