package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

_aws_provider(region) := {
	"name": "aws",
	"full_name": "registry.terraform.io/hashicorp/aws",
	"expressions": {"region": region},
}

_aws_alias(alias, region) := object.union(_aws_provider(region), {"alias": alias})

# A plan whose resources are bound to providers through the configuration.
# `bindings` maps a resource change to [provider_config_key, config expressions].
_region_plan(provider_config, bindings) := {
	"resource_changes": [rc | some [rc, _, _] in bindings],
	"configuration": {
		"provider_config": provider_config,
		"root_module": {"resources": [{
			"mode": "managed",
			"type": rc.type,
			"name": rc.name,
			"provider_config_key": key,
			"expressions": expressions,
		} |
			some [rc, key, expressions] in bindings
		]},
	},
}

test_aws_allowed_provider_regions if {
	plan := _region_plan(
		{
			"aws": _aws_provider({"constant_value": "eu-central-1"}),
			"aws.acm": _aws_alias("acm", {"constant_value": "us-east-1"}),
		},
		[
			[mock.create("aws_s3_bucket", {}), "aws", {}],
			[mock.create("aws_acm_certificate", {}), "aws.acm", {}],
		],
	)

	count(analysis.deny) == 0 with input as plan
	count(analysis.warn) == 0 with input as plan
}

test_aws_default_provider_outside_allowlist if {
	plan := _region_plan({"aws": _aws_provider({"constant_value": "eu-west-2"})}, [])

	violations := analysis.deny with input as plan

	{[v.rule_id, v.resource] | some v in violations} == {["region_aws_provider_not_allowed", "provider.aws"]}
}

test_aws_default_provider_in_global_region if {
	plan := _region_plan({"aws": _aws_provider({"constant_value": "us-east-1"})}, [])

	mock.rule_ids(analysis.deny) == {"region_aws_provider_not_allowed"} with input as plan
}

test_aws_provider_region_from_variable if {
	plan := object.union(
		_region_plan({"aws": _aws_provider({"references": ["var.region"]})}, []),
		{"variables": {"region": {"value": "us-west-2"}}},
	)

	mock.rule_ids(analysis.deny) == {"region_aws_provider_not_allowed"} with input as plan
}

test_aws_provider_region_unresolved if {
	plan := _region_plan({"aws": _aws_provider({"references": ["local.region"]})}, [])

	count(analysis.deny) == 0 with input as plan
	mock.rule_ids(analysis.warn) == {"region_aws_provider_unresolved"} with input as plan
}

test_aws_regional_resource_through_global_alias if {
	plan := _region_plan(
		{
			"aws": _aws_provider({"constant_value": "eu-west-1"}),
			"aws.acm": _aws_alias("acm", {"constant_value": "us-east-1"}),
		},
		[[mock.create("aws_s3_bucket", {}), "aws.acm", {}]],
	)

	violations := analysis.deny with input as plan

	{[v.rule_id, v.resource] | some v in violations} == {["region_aws_resource_not_allowed", "aws_s3_bucket.test"]}
}

test_aws_resource_level_region if {
	plan := _region_plan(
		{"aws": _aws_provider({"constant_value": "eu-west-1"})},
		[
			[mock.create("aws_s3_bucket", {"region": "us-west-2"}), "aws", {"region": {"constant_value": "us-west-2"}}],
			[mock.create("aws_acm_certificate", {"region": "us-east-1"}), "aws", {"region": {"constant_value": "us-east-1"}}],
			[mock.create("aws_sqs_queue", {"region": "eu-west-1"}), "aws", {}],
		],
	)

	violations := analysis.deny with input as plan

	{[v.rule_id, v.resource] | some v in violations} == {["region_aws_resource_not_allowed", "aws_s3_bucket.test"]}
}

test_aws_allowed_regions_input_overrides_default if {
	plan := _region_plan({"aws": _aws_provider({"constant_value": "eu-west-3"})}, [])

	mock.rule_ids(analysis.deny) == {"region_aws_provider_not_allowed"} with input as plan

	overridden := analysis.deny with input as plan with data.terrakube.inputs as {"allowed_aws_regions": ["eu-west-3"]}
	count(overridden) == 0
}
