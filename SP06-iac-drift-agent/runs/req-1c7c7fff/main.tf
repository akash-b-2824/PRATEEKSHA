module "network" {
  source      = "./modules/network"
  name_prefix = var.name_prefix
  vpc_cidr    = var.vpc_cidr
  tags        = var.tags
  extra_tags  = var.extra_tags
}

module "storage" {
  source      = "./modules/storage"
  name_prefix = var.name_prefix
  account_id  = var.account_id
  tags        = var.tags
  extra_tags  = var.extra_tags
}
