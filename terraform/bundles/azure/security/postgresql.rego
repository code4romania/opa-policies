# Azure security baseline: PostgreSQL firewall rules.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.tfplan

_azure_postgresql_firewall_types := {
	"azurerm_postgresql_flexible_server_firewall_rule",
	"azurerm_postgresql_firewall_rule",
}

# METADATA
# title: PostgreSQL firewalls must not admit the whole internet
deny contains violation if {
	some rc in tfplan.changed_any(_azure_postgresql_firewall_types)
	after := tfplan.after(rc)
	after.start_ip_address == "0.0.0.0"
	after.end_ip_address == "255.255.255.255"
	violation := tfplan.violation(
		"azure_postgresql_firewall_open_to_internet",
		rc.address,
		concat(" ", [
			"PostgreSQL firewall rule admits every IPv4 address.",
			"Use private access (VNet integration) or allow specific addresses.",
		]),
	)
}

# METADATA
# title: PostgreSQL firewalls should not admit all Azure services
# description: The 0.0.0.0–0.0.0.0 rule admits every Azure service, including other customers' resources.
warn contains violation if {
	some rc in tfplan.changed_any(_azure_postgresql_firewall_types)
	after := tfplan.after(rc)
	after.start_ip_address == "0.0.0.0"
	after.end_ip_address == "0.0.0.0"
	violation := tfplan.violation(
		"azure_postgresql_allow_azure_services",
		rc.address,
		"PostgreSQL firewall admits all Azure services, including other tenants. Prefer private access (VNet integration).",
	)
}
