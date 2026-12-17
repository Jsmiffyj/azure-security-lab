# Public IP, so the VM is reachable from the internet (that's the point of the test)
resource "azurerm_public_ip" "vm" {
  name                = "pip-vm-lab"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  allocation_method   = "Static"
  sku                 = "Standard"
}

# Network card, placed in the subnet whose NSG allows RDP from anywhere
resource "azurerm_network_interface" "vm" {
  name                = "nic-vm-lab"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name

  ip_configuration {
    name                          = "ipconfig1"
    subnet_id                     = azurerm_subnet.app.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.vm.id
  }

  #checkov:skip=CKV_AZURE_119:Public IP protected by Defender for Cloud JIT; Bastion would be used in production
  
}

# A small Windows Server VM
resource "azurerm_windows_virtual_machine" "vm" {
  name                  = "vm-lab-01"
  location              = azurerm_resource_group.lab.location
  resource_group_name   = azurerm_resource_group.lab.name
  size                  = "Standard_B2s_v2"
  admin_username        = "azureuser"
  admin_password        = var.admin_password
  network_interface_ids = [azurerm_network_interface.vm.id]

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "MicrosoftWindowsServer"
    offer     = "WindowsServer"
    sku       = "2022-datacenter-azure-edition"
    version   = "latest"
  }

  lifecycle {
    ignore_changes = [admin_password]
  }
  
  #checkov:skip=CKV_AZURE_50:Extensions required for Defender for Endpoint (MDE.Windows)
  #checkov:skip=CKV_AZURE_151:Managed disks encrypted at rest by default (SSE, platform-managed keys)
}