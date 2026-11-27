# Azure security baseline: App Service and Function App transport.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.tfplan

_azure_app_types := {
	"azurerm_linux_web_app",
	"azurerm_windows_web_app",
	"azurerm_linux_function_app",
	"azurerm_windows_function_app",
}

_azure_app_site_configs contains [rc.address, site_config] if {
	some rc in tfplan.changed_any(_azure_app_types)
	some site_config in tfplan.as_array(object.get(tfplan.after(rc), "site_config", []))
}

# METADATA
# title: Apps should accept HTTPS only
warn contains violation if {
	some rc in tfplan.changed_any(_azure_app_types)
	tfplan.after(rc).https_only == false
	violation := tfplan.violation(
		"azure_app_service_https_only_disabled",
		rc.address,
		"App accepts plain HTTP. Set https_only = true.",
	)
}

# METADATA
# title: Apps should require TLS 1.2 or newer
warn contains violation if {
	some [address, site_config] in _azure_app_site_configs
	version := site_config.minimum_tls_version
	version in {"1.0", "1.1"}
	violation := tfplan.violation(
		"azure_app_service_tls_outdated",
		address,
		sprintf("App accepts TLS %s. Set site_config.minimum_tls_version = \"1.2\".", [version]),
	)
}

# METADATA
# title: Apps should not accept plain FTP
warn contains violation if {
	some [address, site_config] in _azure_app_site_configs
	site_config.ftps_state == "AllAllowed"
	violation := tfplan.violation(
		"azure_app_service_ftps_allowed",
		address,
		"App accepts plain FTP. Set site_config.ftps_state to \"FtpsOnly\" or \"Disabled\".",
	)
}
