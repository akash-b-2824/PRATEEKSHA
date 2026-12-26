"""Maps resource addresses to the keys used in the `extra_tags` variable."""
KEY_BY_ADDRESS = {
    "module.network.aws_vpc.this": "vpc",
    "module.network.aws_subnet.private": "subnet",
    "module.storage.aws_s3_bucket.this": "bucket",
}
