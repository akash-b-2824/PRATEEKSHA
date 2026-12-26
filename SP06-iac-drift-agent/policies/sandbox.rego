# Rego equivalents of the Python rules P003, P006 and P008 (see sp06/agents/policy.py).
# Input is the plan JSON. Evaluate with:
#   opa eval -I -d policies/sandbox.rego data.sp06.sandbox.deny < plan.json
package sp06.sandbox

import rego.v1

approved_types := {
	"aws_vpc", "aws_subnet", "aws_s3_bucket",
	"aws_s3_bucket_public_access_block",
	"aws_s3_bucket_server_side_encryption_configuration",
	"aws_s3_bucket_versioning",
}

required_tags := {"Owner", "Environment", "Project", "ManagedBy"}

taggable := {"aws_vpc", "aws_subnet", "aws_s3_bucket"}

deny contains msg if {
	some rc in input.resource_changes
	"delete" in rc.change.actions
	msg := sprintf("P003: %s would be deleted or replaced", [rc.address])
}

deny contains msg if {
	some rc in input.resource_changes
	not rc.type in approved_types
	msg := sprintf("P008: resource type %s is not approved", [rc.type])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type in taggable
	rc.change.after != null
	some tag in required_tags
	not rc.change.after.tags[tag]
	msg := sprintf("P006: %s missing required tag %s", [rc.address, tag])
}

default allow := false

allow if count(deny) == 0
