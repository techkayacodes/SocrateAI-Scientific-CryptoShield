# Plan B [P1.4 / Wave B5.4] — Multi-Cloud KMS / CloudHSM Asymmetric Signing Key Policy (AWS / GCP / Azure)
# Epistemic basis:
#   - OFFICIAL_POLICY: NSA PP-26-4956, CNSA 2.0, Chrome 164 (Mar 15 2027), FIPS 140-3 Level 3 HSM non-exportable keys.
#   - PEER_REVIEWED: arXiv:2603.28846 (secp256k1/P-256 margin erosion -> mandate P-384 / HSM-backed signing keys).

resource "aws_kms_key" "custody_p384_signer" {
  description              = "CryptoShield Plan B5.4 P-384 signing key (non-exportable, 30-day deletion window)"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P384"
  deletion_window_in_days  = 30
  multi_region             = false

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowCustodySignerRoleOnly"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${var.aws_account_id}:role/custody-signer-p384" }
        Action    = ["kms:Sign", "kms:GetPublicKey", "kms:DescribeKey"]
        Resource  = "*"
      }
    ]
  })
}

resource "google_kms_crypto_key" "custody_hsm_p384_signer" {
  name                       = "custody-hsm-p384-signer"
  key_ring                   = google_kms_key_ring.custody.id
  purpose                    = "ASYMMETRIC_SIGN"
  destroy_scheduled_duration = "2592000s"

  version_template {
    algorithm        = "EC_SIGN_P384_SHA384"
    protection_level = "HSM"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_key_vault" "custody_hsm_vault" {
  name                       = "kv-cryptoshield-custody-hsm"
  location                   = var.azure_location
  resource_group_name        = var.azure_resource_group
  tenant_id                  = var.azure_tenant_id
  sku_name                   = "premium"
  soft_delete_retention_days = 90
  purge_protection_enabled   = true
}

resource "azurerm_key_vault_key" "custody_hsm_p384_signer" {
  name         = "custody-hsm-p384-signer"
  key_vault_id = azurerm_key_vault.custody_hsm_vault.id
  key_type     = "EC-HSM"
  curve        = "P-384"
  key_opts     = ["sign", "verify"]
  exportable   = false
}
