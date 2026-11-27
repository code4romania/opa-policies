package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

_sg(ingress) := mock.create("aws_security_group", {"ingress": ingress})

_ingress(protocol, from, to, cidrs) := {
	"protocol": protocol,
	"from_port": from,
	"to_port": to,
	"cidr_blocks": cidrs,
	"ipv6_cidr_blocks": [],
}

test_sg_inline_ssh_open if {
	plan := mock.plan([_sg([_ingress("tcp", 22, 22, ["0.0.0.0/0"])])])

	mock.rule_ids(analysis.deny) == {"aws_sg_ssh_open_to_internet"} with input as plan
}

test_sg_port_range_covering_rdp_and_databases if {
	plan := mock.plan([_sg([_ingress("tcp", 3000, 6000, ["0.0.0.0/0"])])])

	violations := analysis.deny with input as plan

	mock.rule_ids(violations) == {"aws_sg_rdp_open_to_internet", "aws_sg_db_port_open_to_internet"}
	some v in violations
	v.rule_id == "aws_sg_db_port_open_to_internet"
	contains(v.message, "3306, 5432")
}

test_sg_rule_ipv6_open if {
	after := {
		"type": "ingress",
		"protocol": "tcp",
		"from_port": 3389,
		"to_port": 3389,
		"cidr_blocks": null,
		"ipv6_cidr_blocks": ["::/0"],
	}

	plan := mock.plan([mock.create("aws_security_group_rule", after)])

	mock.rule_ids(analysis.deny) == {"aws_sg_rdp_open_to_internet"} with input as plan
}

test_sg_rule_egress_ignored if {
	after := {"type": "egress", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]}

	count(analysis.deny) == 0 with input as mock.plan([mock.create("aws_security_group_rule", after)])
}

test_vpc_ingress_rule_all_protocols if {
	after := {"ip_protocol": "-1", "from_port": null, "to_port": null, "cidr_ipv4": "0.0.0.0/0", "cidr_ipv6": null}
	plan := mock.plan([mock.create("aws_vpc_security_group_ingress_rule", after)])

	mock.rule_ids(analysis.deny) == {"aws_sg_all_ports_open_to_internet"} with input as plan
}

test_vpc_ingress_rule_database_port if {
	after := {"ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv4": "0.0.0.0/0", "cidr_ipv6": null}
	plan := mock.plan([mock.create("aws_vpc_security_group_ingress_rule", after)])

	mock.rule_ids(analysis.deny) == {"aws_sg_db_port_open_to_internet"} with input as plan
}

test_sg_full_tcp_range_is_all_ports_only if {
	plan := mock.plan([_sg([_ingress("tcp", 0, 65535, ["0.0.0.0/0"])])])

	mock.rule_ids(analysis.deny) == {"aws_sg_all_ports_open_to_internet"} with input as plan
}

test_sg_allowed_ingress if {
	plan := mock.plan([_sg([
		_ingress("tcp", 443, 443, ["0.0.0.0/0"]),
		_ingress("tcp", 22, 22, ["10.0.0.0/16"]),
		_ingress("udp", 22, 22, ["0.0.0.0/0"]),
	])])

	count(analysis.deny) == 0 with input as plan
}

test_sg_db_ports_input_overrides_default if {
	plan := mock.plan([_sg([_ingress("tcp", 8080, 8080, ["0.0.0.0/0"])])])

	count(analysis.deny) == 0 with input as plan

	violations := analysis.deny with input as plan with data.terrakube.inputs as {"db_ports": [8080]}
	mock.rule_ids(violations) == {"aws_sg_db_port_open_to_internet"}
}
