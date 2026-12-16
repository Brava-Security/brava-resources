terraform {
  required_version = ">= 1.5"
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 2.47"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.90"
    }
  }
}

# ---------------------------------------------------------------------------
# Brava Attack Simulation — Azure Footprint
#
# Creates the Entra ID app registration the Brava runner authenticates AS to
# execute attack simulations and collect telemetry in this subscription, an
# explicit list of subscriptions, or non-prod management groups.
#
# Authentication footprint model - our identity, your grant, no customer secret
# the runner runs in Brava's scope and federates into
# this tenant via Workload Identity Federation. A federated identity credential
# on this app trusts Brava's AWS Cognito Identity Pool — no secret ever leaves
# your environment. A client-secret fallback (use_oidc = false) is available for
# environments that cannot federate.
#
# Submit the outputs (tenantId, clientId, subscriptionId) to Brava when
# registering the Azure environment.
# ---------------------------------------------------------------------------

# ── Variables ──────────────────────────────────────────────────────────────

variable "tenant_id" {
  type        = string
  description = "Azure AD (Entra ID) tenant ID."
}

variable "subscription_id" {
  type        = string
  description = "Host subscription ID for the azurerm provider (and the default target subscription when neither management_group_ids nor target_subscription_ids is set)."
}

variable "management_group_ids" {
  type        = set(string)
  default     = []
  description = "Optional set of non-prod Azure Management Group IDs (e.g. [\"mg-nonprod\"] or [\"/providers/Microsoft.Management/managementGroups/mg-nonprod\"]) on which to grant simulation RBAC roles so child subscriptions inherit access."

  validation {
    condition = alltrue([
      for mg in var.management_group_ids :
      can(regex("(?i)^(/providers/Microsoft\\.Management/managementGroups/)?[0-9A-Za-z._()-]{1,90}$", trimspace(mg))) &&
      !endswith(trimspace(mg), ".")
    ])
    error_message = "Each entry in management_group_ids must be a bare management group ID or '/providers/Microsoft.Management/managementGroups/<id>' (1-90 chars, no trailing period)."
  }
}

variable "target_subscription_ids" {
  type        = set(string)
  default     = []
  description = "Optional set of non-prod Azure subscription GUIDs on which to grant simulation RBAC roles when management_group_ids is empty. Defaults to [var.subscription_id]."

  validation {
    condition = alltrue([
      for s in var.target_subscription_ids :
      can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", trimspace(s)))
    ])
    error_message = "Each entry in target_subscription_ids must be a valid Azure subscription GUID."
  }
}

variable "application_name" {
  type        = string
  default     = "brava-attack-simulation-footprint"
  description = "Display name for the footprint Entra ID app registration."
}

variable "use_oidc" {
  type        = bool
  default     = true
  description = "When true (default), trust Brava's AWS Cognito via Workload Identity Federation — no secret. When false, generate a client secret to share with Brava."
}

variable "brava_cognito_identity_pool_id" {
  type        = string
  default     = ""
  description = "Brava's Cognito Identity Pool ID (provided by Brava; required when use_oidc = true)."
}

variable "brava_cognito_identity_id" {
  type        = string
  default     = ""
  description = "Brava's Cognito Identity ID for this tenant (provided by Brava; required when use_oidc = true)."
}

variable "client_secret_expiry_days" {
  type        = number
  default     = 365
  description = "Validity period in days for the generated client secret (ignored when use_oidc = true)."
}

variable "host_subscription_in_management_group" {
  type        = bool
  default     = false
  description = "Set to true when subscription_id is inside one of management_group_ids (or is a dedicated non-target host subscription) to skip direct host-subscription RBAC bindings in management-group mode. Defaults to false so existing single-subscription setups switching to management_group_ids keep simulation roles on subscription_id."
}

# ── Locals ─────────────────────────────────────────────────────────────────

locals {
  role_scope           = "/subscriptions/${var.subscription_id}"
  host_subscription_id = lower(trimspace(var.subscription_id))
  secret_expiry_hours  = var.client_secret_expiry_days * 24

  simulation_roles = toset([
    "Contributor",
    "Role Based Access Control Administrator",
    "Security Reader",
    "Monitoring Reader",
  ])

  normalized_management_group_ids = toset([
    for mg in var.management_group_ids :
    "/providers/Microsoft.Management/managementGroups/${lower(regex("([^/]+)$", trimspace(mg))[0])}"
  ])

  normalized_target_subscription_ids = toset([
    for s in var.target_subscription_ids : lower(trimspace(s))
  ])

  effective_subscription_targets = (
    length(local.normalized_target_subscription_ids) > 0
    ? local.normalized_target_subscription_ids
    : toset([local.host_subscription_id])
  )

  keep_host_in_management_group_mode = length(local.normalized_management_group_ids) > 0 && !var.host_subscription_in_management_group

  host_subscription_iam_count = (
    local.keep_host_in_management_group_mode || (length(local.normalized_management_group_ids) == 0 && contains(local.effective_subscription_targets, local.host_subscription_id))
    ? 1
    : 0
  )

  additional_subscription_iam_targets = (
    length(local.normalized_management_group_ids) > 0
    ? toset([])
    : setsubtract(local.effective_subscription_targets, toset([local.host_subscription_id]))
  )

  management_group_role_bindings = {
    for pair in setproduct(local.normalized_management_group_ids, local.simulation_roles) :
    "${pair[0]}::${pair[1]}" => {
      scope = pair[0]
      role  = pair[1]
    }
  }

  subscription_role_bindings = {
    for pair in setproduct(local.additional_subscription_iam_targets, local.simulation_roles) :
    "${pair[0]}::${pair[1]}" => {
      scope = "/subscriptions/${pair[0]}"
      role  = pair[1]
    }
  }
}

# ── Providers ──────────────────────────────────────────────────────────────

provider "azuread" {}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

# ── App registration + service principal ───────────────────────────────────

# Resolve the caller's object ID so non-Global-Admin operators own the app they
# create and can attach the service principal and federated credential.
data "azuread_client_config" "current" {}

# The footprint app. The runner federates into this tenant as this app and acts
# with the RBAC roles assigned below.
resource "azuread_application" "footprint" {
  display_name = var.application_name
  owners       = [data.azuread_client_config.current.object_id]

  lifecycle {
    ignore_changes = [owners]
    precondition {
      condition     = !var.host_subscription_in_management_group || length(local.normalized_management_group_ids) > 0
      error_message = "host_subscription_in_management_group = true requires at least one management group in management_group_ids."
    }
  }
}

resource "azuread_service_principal" "footprint" {
  client_id = azuread_application.footprint.client_id
  owners    = [data.azuread_client_config.current.object_id]

  lifecycle {
    ignore_changes = [owners]
  }
}

# WIF (default): federated identity credential trusting Brava's AWS Cognito.
# Both EC2 and EKS runner hosts assume the same Brava AWS role, mint a Cognito
# OpenID token, and exchange it here — so this trust is host-independent.
resource "azuread_application_federated_identity_credential" "aws_cognito" {
  count          = var.use_oidc ? 1 : 0
  application_id = azuread_application.footprint.id
  display_name   = "brava-aws-cognito-oidc"
  description    = "Trusts the Brava attack-simulation runner via AWS Cognito Workload Identity Federation."
  issuer         = "https://cognito-identity.amazonaws.com"
  subject        = var.brava_cognito_identity_id
  audiences      = [var.brava_cognito_identity_pool_id]
}

# Client-secret fallback (use_oidc = false): share the secret with Brava.
resource "azuread_application_password" "footprint" {
  count             = var.use_oidc ? 0 : 1
  application_id    = azuread_application.footprint.id
  end_date_relative = "${local.secret_expiry_hours}h"
}

# ── RBAC — execute simulations + collect telemetry ──────────────────────────
#
# Attack simulations create, modify, and delete resources, so the footprint
# needs broad write access (Contributor) plus the ability to manipulate RBAC
# for identity-tactic simulations (Role Based Access Control Administrator) —
# the Azure analogue of the GCP footprint's editor + projectIamAdmin grants.
# Security Reader / Monitoring Reader cover telemetry collection (Defender for
# Cloud alerts, Activity Logs, Azure Monitor).
#
# Preserve original single-subscription resource addresses via count + moved
# blocks so existing single-subscription Terraform states upgrade with zero
# RBAC churn.

resource "azurerm_role_assignment" "contributor" {
  count                = local.host_subscription_iam_count
  scope                = local.role_scope
  role_definition_name = "Contributor"
  principal_id         = azuread_service_principal.footprint.object_id
  principal_type       = "ServicePrincipal"
}

moved {
  from = azurerm_role_assignment.contributor
  to   = azurerm_role_assignment.contributor[0]
}

resource "azurerm_role_assignment" "rbac_administrator" {
  count                = local.host_subscription_iam_count
  scope                = local.role_scope
  role_definition_name = "Role Based Access Control Administrator"
  principal_id         = azuread_service_principal.footprint.object_id
  principal_type       = "ServicePrincipal"
}

moved {
  from = azurerm_role_assignment.rbac_administrator
  to   = azurerm_role_assignment.rbac_administrator[0]
}

resource "azurerm_role_assignment" "security_reader" {
  count                = local.host_subscription_iam_count
  scope                = local.role_scope
  role_definition_name = "Security Reader"
  principal_id         = azuread_service_principal.footprint.object_id
  principal_type       = "ServicePrincipal"
}

moved {
  from = azurerm_role_assignment.security_reader
  to   = azurerm_role_assignment.security_reader[0]
}

resource "azurerm_role_assignment" "monitoring_reader" {
  count                = local.host_subscription_iam_count
  scope                = local.role_scope
  role_definition_name = "Monitoring Reader"
  principal_id         = azuread_service_principal.footprint.object_id
  principal_type       = "ServicePrincipal"
}

moved {
  from = azurerm_role_assignment.monitoring_reader
  to   = azurerm_role_assignment.monitoring_reader[0]
}

resource "azurerm_role_assignment" "management_group_roles" {
  for_each             = local.management_group_role_bindings
  scope                = each.value.scope
  role_definition_name = each.value.role
  principal_id         = azuread_service_principal.footprint.object_id
  principal_type       = "ServicePrincipal"

  lifecycle {
    precondition {
      condition     = !contains(local.normalized_management_group_ids, "/providers/Microsoft.Management/managementGroups/${lower(trimspace(var.tenant_id))}")
      error_message = "management_group_ids must not include the Tenant Root Group (tenant_id), as enrolling it would grant simulation RBAC across production subscriptions."
    }
  }
}

resource "azurerm_role_assignment" "subscription_roles" {
  for_each             = local.subscription_role_bindings
  scope                = each.value.scope
  role_definition_name = each.value.role
  principal_id         = azuread_service_principal.footprint.object_id
  principal_type       = "ServicePrincipal"
}

# ── Outputs — submit to Brava when registering the environment ──────────────

output "tenant_id" {
  description = "Entra ID tenant ID. Provide to Brava when registering the Azure environment."
  value       = var.tenant_id
}

output "client_id" {
  description = "Footprint app (client) ID. Provide to Brava when registering the Azure environment."
  value       = azuread_application.footprint.client_id
}

output "subscription_id" {
  description = "Host subscription ID. Provide to Brava when registering the Azure environment."
  value       = var.subscription_id
}

output "enrolled_management_group_ids" {
  description = "Normalized Azure management group scopes granted simulation RBAC inheritance."
  value       = local.normalized_management_group_ids
}

output "enrolled_subscription_ids" {
  description = "Azure subscription IDs directly granted simulation RBAC bindings (in management-group mode, reports the host subscription unless host_subscription_in_management_group = true)."
  value       = length(local.normalized_management_group_ids) > 0 ? (var.host_subscription_in_management_group ? toset([]) : toset([local.host_subscription_id])) : local.effective_subscription_targets
}

# Only populated in client-secret fallback mode (use_oidc = false).
# WARNING: terraform.tfstate stores this in plaintext — use a remote backend
# and do not commit state. In WIF mode (default) the state contains no secrets.
output "client_secret" {
  description = "Footprint client secret (client-secret fallback only). Empty in WIF mode."
  value       = var.use_oidc ? "" : azuread_application_password.footprint[0].value
  sensitive   = true
}
