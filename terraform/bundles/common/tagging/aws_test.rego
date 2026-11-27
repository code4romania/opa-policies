package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

# Binds every change to the root "aws" provider, with or without default_tags.
_tagging_plan(changes, default_tags) := object.union(mock.plan(changes), {"configuration": {
	"provider_config": {"aws": {"name": "aws", "expressions": default_tags}},
	"root_module": {"resources": [{
		"mode": "managed",
		"type": rc.type,
		"name": rc.name,
		"provider_config_key": "aws",
	} |
		some rc in changes
	]},
}})

_with_default_tags := {"default_tags": [{"tags": {"constant_value": {"app": "web", "env": "production"}}}]}

test_aws_tags_all_complete if {
	rc := mock.create("aws_s3_bucket", {"tags": null, "tags_all": {"app": "web", "env": "production"}})

	count(analysis.deny) == 0 with input as _tagging_plan([rc], _with_default_tags)
}

test_aws_tags_all_missing_key if {
	rc := mock.create("aws_s3_bucket", {"tags": {"app": "web"}, "tags_all": {"app": "web"}})

	violations := analysis.deny with input as _tagging_plan([rc], {})

	mock.rule_ids(violations) == {"tags_aws_missing_required"}
	some v in violations
	contains(v.message, ": env.")
}

test_aws_untagged_without_default_tags if {
	rc := mock.with_unknown(mock.create("aws_s3_bucket", {"tags": null}), {"tags_all": true})

	mock.rule_ids(analysis.deny) == {"tags_aws_missing_required"} with input as _tagging_plan([rc], {})
}

test_aws_unknown_tags_all_with_default_tags_is_skipped if {
	rc := mock.with_unknown(mock.create("aws_s3_bucket", {"tags": null}), {"tags_all": true})

	count(analysis.deny) == 0 with input as _tagging_plan([rc], _with_default_tags)
}

test_aws_untaggable_resource_is_skipped if {
	rc := mock.create("aws_s3_bucket_public_access_block", {"block_public_acls": true})

	count(analysis.deny) == 0 with input as _tagging_plan([rc], {})
}

test_aws_required_tags_input if {
	rc := mock.create("aws_s3_bucket", {"tags": null, "tags_all": {"app": "web", "env": "production"}})
	inputs := {"required_tags": ["app", "env", "team"]}

	violations := analysis.deny with input as _tagging_plan([rc], _with_default_tags) with data.terrakube.inputs as inputs

	mock.rule_ids(violations) == {"tags_aws_missing_required"}
}
