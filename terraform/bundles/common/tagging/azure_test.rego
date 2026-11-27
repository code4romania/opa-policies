package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

test_azure_tags_complete if {
	plan := mock.plan([mock.create("azurerm_resource_group", {"tags": {"app": "web", "env": "production"}})])

	count(analysis.deny) == 0 with input as plan
}

test_azure_tags_missing if {
	plan := mock.plan([
		mock.create("azurerm_resource_group", {"tags": {"app": "web"}}),
		mock.create("azurerm_storage_account", {"tags": null}),
		mock.create("azurerm_storage_container", {"container_access_type": "private"}),
	])

	violations := analysis.deny with input as plan

	{[v.rule_id, v.resource] | some v in violations} == {
		["tags_azure_missing_required", "azurerm_resource_group.test"],
		["tags_azure_missing_required", "azurerm_storage_account.test"],
	}
}
