# Required tags on AWS resources.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.config
import data.terraform.lib.params
import data.terraform.lib.tags
import data.terraform.lib.tfplan

_aws_required_tags := params.get("required_tags", ["app", "env"])

# The tags a resource will carry. `tags_all` (resource tags merged with the
# provider's default_tags) is known at plan time whenever the provider sets
# default_tags. Without default_tags it stays unknown until apply, so fall
# back to the resource's own tags. Resources with neither are not taggable.
_aws_effective_tags(rc) := after.tags_all if {
	after := tfplan.after(rc)
	"tags_all" in object.keys(after)
}

_aws_effective_tags(rc) := after.tags if {
	after := tfplan.after(rc)
	not "tags_all" in object.keys(after)
	"tags" in object.keys(after)
	tfplan.unknown(rc, ["tags_all"])
	not _aws_provider_has_default_tags(rc)
}

_aws_provider_has_default_tags(rc) if {
	cfg := input.configuration.provider_config[config.provider_config_key(rc)]
	count(object.get(cfg, ["expressions", "default_tags"], [])) > 0
}

# METADATA
# title: Taggable AWS resources must carry the required tags
# description: |
#   Checks the resource's tags merged with the provider's default_tags, so
#   tags set through default_tags count. Resources that cannot be tagged are
#   skipped, as are resources whose tags are unknown until apply.
deny contains violation if {
	some rc in tfplan.changes
	tfplan.is_aws(rc)
	missing := tags.missing(_aws_effective_tags(rc), _aws_required_tags)
	count(missing) > 0
	violation := tfplan.violation(
		"tags_aws_missing_required",
		rc.address,
		sprintf(
			"Missing required tag(s): %s. Add them to the provider's default_tags or to the resource.",
			[concat(", ", sort(missing))],
		),
	)
}
