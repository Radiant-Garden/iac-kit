# Example root: checks a register against an inventory and exposes the model.
#
#   tofu init && tofu plan
#   tofu plan -var register_file=invalid/key-not-registered.yml -var inventory_file=invalid/inventory.json
#                                                    # fails, see invalid/
#
# inventory.json is what the secrets-sops module reads from this directory's
# SOPS files (.sops.yaml, secrets/controller.enc.env, group_vars/all.sops.yaml)
# with fixed dates, so the example needs neither git nor a key. A repository
# does not write it by hand: bin/secrets reads the files and their history.

variable "register_file" {
  description = "Register to read, relative to this directory."
  type        = string
  default     = "secrets/register.yml"
}

variable "inventory_file" {
  description = "Inventory to check it against, relative to this directory. The registers in invalid/ go with invalid/inventory.json."
  type        = string
  default     = "inventory.json"
}

module "secrets" {
  source    = "../../tofu/modules/secrets"
  register  = yamldecode(file("${path.module}/${var.register_file}"))
  inventory = jsondecode(file("${path.module}/${var.inventory_file}"))
}

output "secrets" {
  value = {
    people      = module.secrets.people
    issuers     = module.secrets.issuers
    credentials = module.secrets.credentials
  }
}
