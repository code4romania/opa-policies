# Azure security baseline: network security group rules from the internet.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.network
import data.terraform.lib.params
import data.terraform.lib.tfplan

_azure_db_ports := params.get("db_ports", network.default_db_ports)

_azure_port_checks := [
	{"rule_id": "azure_nsg_ssh_open_to_internet", "service": "SSH", "ports": [22]},
	{"rule_id": "azure_nsg_rdp_open_to_internet", "service": "RDP", "ports": [3389]},
	{"rule_id": "azure_nsg_db_port_open_to_internet", "service": "database", "ports": _azure_db_ports},
]

# NSG rules as [address, rule block], from standalone rules and inline `security_rule` blocks.
_azure_nsg_rules contains [rc.address, tfplan.after(rc)] if {
	some rc in tfplan.changed("azurerm_network_security_rule")
}

_azure_nsg_rules contains [rc.address, block] if {
	some rc in tfplan.changed("azurerm_network_security_group")
	some block in tfplan.as_array(object.get(tfplan.after(rc), "security_rule", []))
}

# Inbound allow rules from the internet, one entry per destination port range.
_azure_world_inbound contains rule if {
	some [address, block] in _azure_nsg_rules
	lower(block.direction) == "inbound"
	lower(block.access) == "allow"
	network.carries_tcp(block.protocol)
	network.azure_open_to_world(array.concat(
		tfplan.as_array(object.get(block, "source_address_prefix", null)),
		tfplan.as_array(object.get(block, "source_address_prefixes", null)),
	))
	some range in network.azure_port_ranges(array.concat(
		tfplan.as_array(object.get(block, "destination_port_range", null)),
		tfplan.as_array(object.get(block, "destination_port_ranges", null)),
	))
	rule := {"address": address, "name": object.get(block, "name", ""), "ports": range}
}

# METADATA
# title: NSG rules must not open every port to the internet
deny contains violation if {
	some rule in _azure_world_inbound
	network.full_range(rule.ports)
	violation := tfplan.violation(
		"azure_nsg_all_ports_open_to_internet",
		rule.address,
		sprintf("NSG rule %q allows every port from the internet. Open only the ports the service needs.", [rule.name]),
	)
}

# METADATA
# title: NSG rules must not open SSH, RDP or database ports to the internet
# description: Each class has its own rule ID so that exemptions stay narrow.
deny contains violation if {
	some rule in _azure_world_inbound
	not network.full_range(rule.ports)
	some check in _azure_port_checks
	matched := [port | some port in check.ports; network.covers_port(rule.ports, port)]
	count(matched) > 0
	violation := tfplan.violation(
		check.rule_id,
		rule.address,
		sprintf(
			"NSG rule %q allows %s (port %s) from the internet. Restrict the source, or use Azure Bastion or a VPN.",
			[rule.name, check.service, concat(", ", [format_int(port, 10) | some port in matched])],
		),
	)
}
