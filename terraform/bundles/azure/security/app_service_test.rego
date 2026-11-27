package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

test_app_service_insecure_transport if {
	plan := mock.plan([mock.create("azurerm_linux_web_app", {
		"https_only": false,
		"site_config": [{"minimum_tls_version": "1.0", "ftps_state": "AllAllowed"}],
	})])

	mock.rule_ids(analysis.warn) == {
		"azure_app_service_https_only_disabled",
		"azure_app_service_tls_outdated",
		"azure_app_service_ftps_allowed",
	} with input as plan
}

test_app_service_compliant if {
	plan := mock.plan([mock.create("azurerm_linux_function_app", {
		"https_only": true,
		"site_config": [{"minimum_tls_version": "1.2", "ftps_state": "Disabled"}],
	})])

	count(analysis.warn) == 0 with input as plan
}
