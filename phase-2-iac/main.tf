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
  subscription_id = "bd1c2a00-88e1-4e9c-8e1e-e2525eb895c5"
}

# --- A separate resource group, so the whole phase can be removed in one go ---
resource "azurerm_resource_group" "lab" {
  name     = "rg-lab-iac"
  location = "uksouth"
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

  security_rule {
    name                       = "allow-rdp-from-anywhere"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "3389"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "app" {
  subnet_id                 = azurerm_subnet.app.id
  network_security_group_id = azurerm_network_security_group.app.id
}

# --- INSECURE ON PURPOSE: storage allowing HTTP and public access ---
resource "azurerm_storage_account" "lab" {
  name                     = "stlabiacjosh1215"   # <-- change this
  resource_group_name      = azurerm_resource_group.lab.name
  location                 = azurerm_resource_group.lab.location
  account_tier             = "Standard"
  account_replication_type = "LRS"

  https_traffic_only_enabled      = false
  allow_nested_items_to_be_public = true
  public_network_access_enabled   = true
}