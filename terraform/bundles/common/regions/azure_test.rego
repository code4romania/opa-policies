package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

_azure_located(type, name, location) := mock.named(mock.create(type, {"location": location}), name)

test_azure_allowed_locations if {
	plan := mock.plan([
		_azure_located("azurerm_resource_group", "display_name", "North Europe"),
		_azure_located("azurerm_resource_group", "normalized", "westeurope"),
		_azure_located("azurerm_private_dns_zone", "global", "global"),
	])

	count(analysis.deny) == 0 with input as plan
}

test_azure_location_outside_allowlist if {
	plan := mock.plan([_azure_located("azurerm_resource_group", "us", "East US")])

	violations := analysis.deny with input as plan

	mock.rule_ids(violations) == {"region_azure_location_not_allowed"}
	{v.resource | some v in violations} == {"azurerm_resource_group.us"}
}

test_azure_locations_input_overrides_default if {
	plan := mock.plan([_azure_located("azurerm_resource_group", "sweden", "Sweden Central")])
	inputs := {"allowed_azure_locations": ["swedencentral"]}

	count(analysis.deny) == 0 with input as plan with data.terrakube.inputs as inputs
}
