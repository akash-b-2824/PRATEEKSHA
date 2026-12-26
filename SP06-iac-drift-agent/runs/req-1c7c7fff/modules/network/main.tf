resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = false

  tags = merge(var.tags, lookup(var.extra_tags, "vpc", {}), { Name = "${var.name_prefix}-vpc" })
}

resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 2, 0)
  map_public_ip_on_launch = false

  tags = merge(var.tags, lookup(var.extra_tags, "subnet", {}), { Name = "${var.name_prefix}-private" })
}
