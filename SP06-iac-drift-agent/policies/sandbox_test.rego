package sp06.sandbox_test

import rego.v1

import data.sp06.sandbox

good_tags := {"Owner": "a", "Environment": "sandbox", "Project": "p", "ManagedBy": "terraform"}

test_create_with_tags_allowed if {
	sandbox.allow with input as {"resource_changes": [{"address": "module.network.aws_vpc.this", "type": "aws_vpc",
		"change": {"actions": ["create"], "after": {"tags": good_tags}}}]}
}

test_delete_denied if {
	not sandbox.allow with input as {"resource_changes": [{"address": "module.storage.aws_s3_bucket.this", "type": "aws_s3_bucket",
		"change": {"actions": ["delete"], "after": null}}]}
}

test_unapproved_type_denied if {
	not sandbox.allow with input as {"resource_changes": [{"address": "aws_instance.x", "type": "aws_instance",
		"change": {"actions": ["create"], "after": {}}}]}
}

test_missing_tag_denied if {
	not sandbox.allow with input as {"resource_changes": [{"address": "module.network.aws_vpc.this", "type": "aws_vpc",
		"change": {"actions": ["create"], "after": {"tags": {"Owner": "a"}}}}]}
}
