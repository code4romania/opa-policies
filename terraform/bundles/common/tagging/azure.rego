# Required tags on Azure resources.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.params
import data.terraform.lib.tags
import data.terraform.lib.tfplan

_azure_required_tags := params.get("required_tags", ["app", "env"])

# METADATA
# title: Taggable Azure resources must carry the required tags
# description: |
#   azurerm has no provider-level default tags, so each resource must set
#   them. Resources without a `tags` argument are skipped.
deny contains violation if {
	some rc in tfplan.changes
	tfplan.is_azurerm(rc)
	after := tfplan.after(rc)
	"tags" in object.keys(after)
	missing := tags.missing(after.tags, _azure_required_tags)
	count(missing) > 0
	violation := tfplan.violation(
		"tags_azure_missing_required",
		rc.address,
		sprintf("Missing required tag(s): %s.", [concat(", ", sort(missing))]),
	)
}
