package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

_pab(value) := {
	"block_public_acls": value,
	"block_public_policy": value,
	"ignore_public_acls": value,
	"restrict_public_buckets": value,
}

test_s3_public_access_block_disabled if {
	after := object.union(_pab(true), {"restrict_public_buckets": false})
	plan := mock.plan([mock.create("aws_s3_bucket_public_access_block", after)])

	violations := analysis.deny with input as plan

	mock.rule_ids(violations) == {"aws_s3_public_access_block_disabled"}
	some v in violations
	contains(v.message, "restrict_public_buckets")
}

test_s3_account_public_access_block_disabled if {
	plan := mock.plan([mock.create("aws_s3_account_public_access_block", _pab(false))])

	mock.rule_ids(analysis.deny) == {"aws_s3_public_access_block_disabled"} with input as plan
}

test_s3_public_access_block_enabled if {
	plan := mock.plan([mock.create("aws_s3_bucket_public_access_block", _pab(true))])

	count(analysis.deny) == 0 with input as plan
}

test_s3_public_access_block_unknown_is_ignored if {
	rc := mock.with_unknown(mock.create("aws_s3_bucket_public_access_block", {}), _pab(true))

	count(analysis.deny) == 0 with input as mock.plan([rc])
}

test_s3_public_canned_acl if {
	plan := mock.plan([mock.create("aws_s3_bucket_acl", {"acl": "public-read"})])

	mock.rule_ids(analysis.deny) == {"aws_s3_public_acl"} with input as plan
}

test_s3_public_grant if {
	after := {"acl": null, "access_control_policy": [{"grant": [{
		"permission": "READ",
		"grantee": [{"type": "Group", "uri": "http://acs.amazonaws.com/groups/global/AllUsers"}],
	}]}]}

	plan := mock.plan([mock.create("aws_s3_bucket_acl", after)])

	mock.rule_ids(analysis.deny) == {"aws_s3_public_acl"} with input as plan
}

test_s3_private_acl if {
	plan := mock.plan([mock.create("aws_s3_bucket_acl", {"acl": "private"})])

	count(analysis.deny) == 0 with input as plan
}
