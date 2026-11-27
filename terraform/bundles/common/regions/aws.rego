# Data residency: AWS regions.
#
# The default provider must sit in an allowed (EU) region. Global services
# whose control plane lives in us-east-1 (ACM certificates for CloudFront,
# WAF for CloudFront, ...) may use an aliased provider in a "global" region,
# but nothing else may be created through it.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.config
import data.terraform.lib.params
import data.terraform.lib.tfplan

_allowed_aws_regions := params.get("allowed_aws_regions", ["eu-central-1", "eu-west-1"])

_global_aws_regions := params.get("global_aws_regions", ["us-east-1"])

# Resource types that are global or must be managed from us-east-1.
_aws_global_type_prefixes := [
	"aws_acm_",
	"aws_cloudfront_",
	"aws_iam_",
	"aws_route53_",
	"aws_shield_",
	"aws_wafv2_",
]

_aws_global_type(type) if {
	some prefix in _aws_global_type_prefixes
	startswith(type, prefix)
}

_aws_provider_region_allowed(_, region) if region in _allowed_aws_regions

_aws_provider_region_allowed(cfg, region) if {
	cfg.alias
	region in _global_aws_regions
}

_aws_resource_region_allowed(_, region) if region in _allowed_aws_regions

_aws_resource_region_allowed(type, region) if {
	region in _global_aws_regions
	_aws_global_type(type)
}

# METADATA
# title: AWS providers must use an allowed region
# description: |
#   The default provider must use one of `allowed_aws_regions`. Aliased
#   providers may also use one of `global_aws_regions`.
deny contains violation if {
	some key, cfg in config.provider_configs("aws")
	some region in config.provider_argument_values(cfg, "region")
	not _aws_provider_region_allowed(cfg, region)
	violation := tfplan.violation(
		"region_aws_provider_not_allowed",
		sprintf("provider.%s", [key]),
		sprintf(
			"AWS provider %q uses region %s. Allowed regions: %s (aliased providers may also use %s).",
			[key, region, concat(", ", _allowed_aws_regions), concat(", ", _global_aws_regions)],
		),
	)
}

# METADATA
# title: AWS resources must stay in an allowed region
# description: |
#   Catches regional resources created through an aliased provider in a
#   global region (AWS provider v5), and resources that set their own
#   `region` argument to a region not allowed for their type (AWS provider v6).
deny contains violation if {
	some rc in tfplan.changes
	tfplan.is_aws(rc)
	not _aws_global_type(rc.type)
	not _aws_sets_own_region(rc)
	cfg := input.configuration.provider_config[config.provider_config_key(rc)]
	cfg.alias
	some region in config.provider_argument_values(cfg, "region")
	region in _global_aws_regions
	not region in _allowed_aws_regions
	violation := _aws_resource_region_violation(rc, region)
}

deny contains violation if {
	some rc in tfplan.changes
	tfplan.is_aws(rc)
	_aws_sets_own_region(rc)
	region := tfplan.after(rc).region
	is_string(region)
	not _aws_resource_region_allowed(rc.type, region)
	violation := _aws_resource_region_violation(rc, region)
}

_aws_sets_own_region(rc) if "region" in object.keys(object.get(config.resource(rc), "expressions", {}))

_aws_resource_region_violation(rc, region) := tfplan.violation(
	"region_aws_resource_not_allowed",
	rc.address,
	sprintf(
		"%s would be created in %s, which is only allowed for global services. Allowed regions: %s.",
		[rc.type, region, concat(", ", _allowed_aws_regions)],
	),
)

# METADATA
# title: AWS provider regions should be resolvable from the plan
# description: |
#   A region set from a local, a module variable or an environment variable
#   cannot be read from the plan, so the region rules cannot check it.
warn contains violation if {
	some key, cfg in config.provider_configs("aws")
	count(config.provider_argument_values(cfg, "region")) == 0
	violation := tfplan.violation(
		"region_aws_provider_unresolved",
		sprintf("provider.%s", [key]),
		concat(" ", [
			sprintf("The region of AWS provider %q cannot be read from the plan, so it was not checked.", [key]),
			"Set it to a literal or a root-module variable.",
		]),
	)
}
