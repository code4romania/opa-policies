package terraform.lib.config_test

import data.terraform.lib.config

aws_config(region_expression) := {
	"name": "aws",
	"full_name": "registry.terraform.io/hashicorp/aws",
	"expressions": {"region": region_expression},
}

test_provider_configs_filter_by_name if {
	plan := {"configuration": {"provider_config": {
		"aws": aws_config({"constant_value": "eu-west-1"}),
		"aws.acm": object.union(aws_config({"constant_value": "us-east-1"}), {"alias": "acm"}),
		"azurerm": {"name": "azurerm"},
	}}}

	keys := object.keys(config.provider_configs("aws")) with input as plan

	keys == {"aws", "aws.acm"}
}

test_argument_constant if {
	config.provider_argument_values(aws_config({"constant_value": "eu-west-1"}), "region") == {"eu-west-1"}
}

test_argument_resolves_root_variables if {
	cfg := aws_config({"references": ["var.ses_region", "var.region"]})
	variables := {"region": {"value": "eu-west-1"}, "ses_region": {"value": null}}

	values := config.provider_argument_values(cfg, "region") with input.variables as variables

	values == {"eu-west-1"}
}

test_argument_unresolvable if {
	config.provider_argument_values(aws_config({"references": ["local.region"]}), "region") == set()
	config.provider_argument_values({"name": "aws", "expressions": {}}, "region") == set()

	module_cfg := object.union(aws_config({"references": ["var.region"]}), {"module_address": "module.x"})
	variables := {"region": {"value": "eu-west-1"}}
	values := config.provider_argument_values(module_cfg, "region") with input.variables as variables
	values == set()
}

test_provider_config_key_root_and_nested_modules if {
	plan := {"configuration": {"root_module": {
		"resources": [{"mode": "managed", "type": "aws_acm_certificate", "name": "cdn", "provider_config_key": "aws.acm"}],
		"module_calls": {"outer": {"module": {"module_calls": {"inner": {"module": {"resources": [{
			"mode": "managed",
			"type": "aws_s3_bucket",
			"name": "this",
			"provider_config_key": "aws",
		}]}}}}}},
	}}}

	root := {"mode": "managed", "type": "aws_acm_certificate", "name": "cdn"}
	nested := {
		"mode": "managed",
		"type": "aws_s3_bucket",
		"name": "this",
		"module_address": `module.outer["a"].module.inner[0]`,
	}

	root_key := config.provider_config_key(root) with input as plan
	root_key == "aws.acm"

	nested_key := config.provider_config_key(nested) with input as plan
	nested_key == "aws"
}
