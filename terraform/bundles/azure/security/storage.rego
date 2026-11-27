# Azure security baseline: storage accounts and containers.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.tfplan

# METADATA
# title: Storage containers must not allow anonymous access
# description: |
#   Both `blob` (anonymous reads) and `container` (anonymous reads and
#   listing) access are public. A container that serves public assets on
#   purpose needs a Terrakube exemption for this rule.
deny contains violation if {
	some rc in tfplan.changed("azurerm_storage_container")
	access := tfplan.after(rc).container_access_type
	access in {"blob", "container"}
	violation := tfplan.violation(
		"azure_storage_container_public",
		rc.address,
		concat(" ", [
			sprintf("Storage container allows anonymous %q access.", [access]),
			"Set container_access_type = \"private\", or request an exemption for a container that is public on purpose.",
		]),
	)
}

# METADATA
# title: Storage accounts should accept HTTPS only
warn contains violation if {
	some rc in tfplan.changed("azurerm_storage_account")
	after := tfplan.after(rc)

	# azurerm 4.x name first, then the 3.x name.
	some attribute in ["https_traffic_only_enabled", "enable_https_traffic_only"]
	after[attribute] == false
	violation := tfplan.violation(
		"azure_storage_https_only_disabled",
		rc.address,
		sprintf("Storage account accepts plain HTTP. Set %s = true.", [attribute]),
	)
}

# METADATA
# title: Storage accounts should require TLS 1.2
warn contains violation if {
	some rc in tfplan.changed("azurerm_storage_account")
	version := tfplan.after(rc).min_tls_version
	version in {"TLS1_0", "TLS1_1"}
	violation := tfplan.violation(
		"azure_storage_tls_outdated",
		rc.address,
		sprintf("Storage account accepts %s. Set min_tls_version = \"TLS1_2\".", [version]),
	)
}
