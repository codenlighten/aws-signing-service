variable "region" {
  type    = string
  default = "us-east-1"
}

variable "name" {
  description = "Prefix for every resource"
  type        = string
  default     = "signing-demo"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,30}$", var.name))
    error_message = "name must be 3 to 31 lower-case letters, digits or '-', starting with a letter."
  }
}

variable "requests_per_second" {
  type    = number
  default = 5
}

variable "request_burst" {
  type    = number
  default = 10
}

variable "log_retention_days" {
  type    = number
  default = 14
}

variable "protect_receipts" {
  description = "Refuse to delete the receipts table. Turn on for anything but a demonstration."
  type        = bool
  default     = false
}

variable "key_deletion_window_days" {
  description = "Days a destroyed key can still be recovered (7 to 30)"
  type        = number
  default     = 7
}

variable "alarm_actions" {
  description = "ARNs to notify, for example an SNS topic"
  type        = list(string)
  default     = []
}
