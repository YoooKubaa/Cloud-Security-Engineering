variable "bucket_name" {
  description = "Globally unique name for the S3 bucket."
  type        = string
}

variable "allow_public" {
  description = "Explicit opt-out for S3 Block Public Access. Defaults to false (secure by default)."
  type        = bool
  default     = false
}

variable "kms_key_id" {
  description = "Optional KMS key ARN/alias for SSE-KMS encryption."
  type        = string
  default     = null
}
