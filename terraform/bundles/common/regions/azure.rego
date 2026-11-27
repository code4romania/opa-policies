# Data residency: Azure locations.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.params
import data.terraform.lib.tfplan

_allowed_azure_locations := params.get("allowed_azure_locations", ["northeurope", "westeurope"])

# "North Europe" and "northeurope" name the same location.
_azure_location(value) := lower(replace(value, " ", ""))

# METADATA
# title: Azure resources must use an allowed location
# description: Resources with location `global` (DNS zones, communication services, ...) are always allowed.
deny contains violation if {
	some rc in tfplan.changes
	tfplan.is_azurerm(rc)
	location := tfplan.after(rc).location
	is_string(location)
	normalized := _azure_location(location)
	normalized != "global"
	not normalized in {_azure_location(allowed) | some allowed in _allowed_azure_locations}
	violation := tfplan.violation(
		"region_azure_location_not_allowed",
		rc.address,
		sprintf(
			"%s would be created in %s. Allowed locations: %s.",
			[rc.type, location, concat(", ", _allowed_azure_locations)],
		),
	)
}
