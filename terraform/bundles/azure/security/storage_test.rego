package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

test_storage_container_public if {
	blob := mock.create("azurerm_storage_container", {"container_access_type": "blob"})
	container := mock.named(mock.create("azurerm_storage_container", {"container_access_type": "container"}), "listing")

	violations := analysis.deny with input as mock.plan([blob, container])

	{[v.rule_id, v.resource] | some v in violations} == {
		["azure_storage_container_public", "azurerm_storage_container.test"],
		["azure_storage_container_public", "azurerm_storage_container.listing"],
	}
}

test_storage_container_private if {
	plan := mock.plan([mock.create("azurerm_storage_container", {"container_access_type": "private"})])

	count(analysis.deny) == 0 with input as plan
}

test_storage_account_transport if {
	v4 := mock.create("azurerm_storage_account", {"https_traffic_only_enabled": false, "min_tls_version": "TLS1_0"})
	v3 := mock.named(mock.create("azurerm_storage_account", {"enable_https_traffic_only": false}), "legacy")

	violations := analysis.warn with input as mock.plan([v4, v3])

	{[v.rule_id, v.resource] | some v in violations} == {
		["azure_storage_https_only_disabled", "azurerm_storage_account.test"],
		["azure_storage_tls_outdated", "azurerm_storage_account.test"],
		["azure_storage_https_only_disabled", "azurerm_storage_account.legacy"],
	}
}

test_storage_account_compliant if {
	after := {"https_traffic_only_enabled": true, "min_tls_version": "TLS1_2"}

	count(analysis.warn) == 0 with input as mock.plan([mock.create("azurerm_storage_account", after)])
}
