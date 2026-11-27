package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

_nsg_rule(overrides) := object.union(
	{
		"name": "rule",
		"direction": "Inbound",
		"access": "Allow",
		"protocol": "Tcp",
		"source_address_prefix": "Internet",
		"source_address_prefixes": [],
		"destination_port_range": "",
		"destination_port_ranges": [],
	},
	overrides,
)

test_nsg_rule_ssh_from_internet if {
	plan := mock.plan([mock.create("azurerm_network_security_rule", _nsg_rule({"destination_port_range": "22"}))])

	mock.rule_ids(analysis.deny) == {"azure_nsg_ssh_open_to_internet"} with input as plan
}

test_nsg_inline_rules if {
	rc := mock.create("azurerm_network_security_group", {"security_rule": [
		_nsg_rule({"name": "rdp", "source_address_prefix": "*", "destination_port_ranges": ["3389", "5432"]}),
		_nsg_rule({
			"name": "everything",
			"protocol": "*",
			"source_address_prefix": "0.0.0.0/0",
			"destination_port_range": "*",
		}),
	]})

	mock.rule_ids(analysis.deny) == {
		"azure_nsg_rdp_open_to_internet",
		"azure_nsg_db_port_open_to_internet",
		"azure_nsg_all_ports_open_to_internet",
	} with input as mock.plan([rc])
}

test_nsg_port_range if {
	rule := _nsg_rule({"destination_port_range": "3300-3400"})

	mock.rule_ids(analysis.deny) == {
		"azure_nsg_rdp_open_to_internet",
		"azure_nsg_db_port_open_to_internet",
	} with input as mock.plan([mock.create("azurerm_network_security_rule", rule)])
}

test_nsg_allowed_rules if {
	rc := mock.create("azurerm_network_security_group", {"security_rule": [
		_nsg_rule({"name": "https", "destination_port_range": "443"}),
		_nsg_rule({"name": "internal-ssh", "source_address_prefix": "VirtualNetwork", "destination_port_range": "22"}),
		_nsg_rule({"name": "deny-ssh", "access": "Deny", "destination_port_range": "22"}),
		_nsg_rule({"name": "outbound", "direction": "Outbound", "destination_port_range": "*"}),
		_nsg_rule({"name": "udp", "protocol": "Udp", "destination_port_range": "22"}),
	]})

	count(analysis.deny) == 0 with input as mock.plan([rc])
}
