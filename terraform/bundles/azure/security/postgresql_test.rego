package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

_firewall(start, end) := mock.create(
	"azurerm_postgresql_flexible_server_firewall_rule",
	{"start_ip_address": start, "end_ip_address": end},
)

test_postgresql_firewall_open_to_internet if {
	plan := mock.plan([_firewall("0.0.0.0", "255.255.255.255")])

	mock.rule_ids(analysis.deny) == {"azure_postgresql_firewall_open_to_internet"} with input as plan
	count(analysis.warn) == 0 with input as plan
}

test_postgresql_firewall_allows_azure_services if {
	plan := mock.plan([_firewall("0.0.0.0", "0.0.0.0")])

	count(analysis.deny) == 0 with input as plan
	mock.rule_ids(analysis.warn) == {"azure_postgresql_allow_azure_services"} with input as plan
}

test_postgresql_firewall_specific_address if {
	plan := mock.plan([_firewall("203.0.113.10", "203.0.113.10")])

	count(analysis.deny) == 0 with input as plan
	count(analysis.warn) == 0 with input as plan
}
