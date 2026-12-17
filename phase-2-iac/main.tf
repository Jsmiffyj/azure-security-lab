# --- Which provider and version to use ---
terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

# --- Connect to your subscription ---
provider "azurerm" {
  features {}
  storage_use_azuread = true
}

# --- A separate resource group, so the whole phase can be removed in one go ---
resource "azurerm_resource_group" "lab" {
  name     = "rg-lab-iac"
  location = "swedencentral"
}

# --- Network ---
resource "azurerm_virtual_network" "lab" {
  name                = "vnet-lab"
  address_space       = ["10.10.0.0/16"]
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
}

resource "azurerm_subnet" "app" {
  name                 = "snet-app"
  resource_group_name  = azurerm_resource_group.lab.name
  virtual_network_name = azurerm_virtual_network.lab.name
  address_prefixes     = ["10.10.1.0/24"]
}

# --- INSECURE ON PURPOSE: RDP open to the whole internet ---
resource "azurerm_network_security_group" "app" {
  name                = "nsg-app"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name

  security_rule = []

  # Defender for Cloud JIT adds and removes rules on this NSG at runtime.
  # Ignore them so Terraform doesn't delete JIT's deny/allow rules.
  lifecycle {
    ignore_changes = [security_rule]
  }
}

resource "azurerm_subnet_network_security_group_association" "app" {
  subnet_id                 = azurerm_subnet.app.id
  network_security_group_id = azurerm_network_security_group.app.id
}

resource "azurerm_storage_account" "lab" {
  name                     = "stlabiacjosh1215"
  resource_group_name      = azurerm_resource_group.lab.name
  location                 = azurerm_resource_group.lab.location
  account_tier             = "Standard"
  account_replication_type = "LRS"

  https_traffic_only_enabled      = true     # was false before
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false    # was true before
  public_network_access_enabled   = false    # was true before
  shared_access_key_enabled       = false

  network_rules {
    default_action = "Deny"
  }

  blob_properties {
    delete_retention_policy {
      days = 7
    }
    container_delete_retention_policy {
      days = 7
    }
  }
  
  #checkov:skip=CKV_AZURE_33:No queues in use; storage logging handled via diagnostic settings
  #checkov:skip=CKV_AZURE_206:Disposable lab data; LRS acceptable
  #checkov:skip=CKV2_AZURE_33:Public network access disabled; no consumers require a private endpoint
  #checkov:skip=CKV2_AZURE_1:Microsoft-managed keys sufficient; no regulatory need for CMK
}