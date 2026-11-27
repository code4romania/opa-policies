# AWS security baseline: security group ingress from the internet.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.network
import data.terraform.lib.params
import data.terraform.lib.tfplan

_aws_db_ports := params.get("db_ports", network.default_db_ports)

_aws_port_checks := [
	{"rule_id": "aws_sg_ssh_open_to_internet", "service": "SSH", "ports": [22]},
	{"rule_id": "aws_sg_rdp_open_to_internet", "service": "RDP", "ports": [3389]},
	{"rule_id": "aws_sg_db_port_open_to_internet", "service": "database", "ports": _aws_db_ports},
]

# Ingress rules from inline `ingress` blocks and from both standalone rule resources.
_aws_ingress contains rule if {
	some rc in tfplan.changed("aws_security_group")
	some block in tfplan.as_array(object.get(tfplan.after(rc), "ingress", []))
	rule := _aws_rule(rc.address, block)
}

_aws_ingress contains rule if {
	some rc in tfplan.changed("aws_security_group_rule")
	after := tfplan.after(rc)
	after.type == "ingress"
	rule := _aws_rule(rc.address, after)
}

_aws_ingress contains rule if {
	some rc in tfplan.changed("aws_vpc_security_group_ingress_rule")
	after := tfplan.after(rc)
	rule := {
		"address": rc.address,
		"cidrs": [cidr |
			some cidr in [object.get(after, "cidr_ipv4", null), object.get(after, "cidr_ipv6", null)]
			is_string(cidr)
		],
		"protocol": after.ip_protocol,
		"ports": network.port_range(object.get(after, "from_port", null), object.get(after, "to_port", null)),
	}
}

_aws_rule(address, block) := {
	"address": address,
	"cidrs": array.concat(
		tfplan.as_array(object.get(block, "cidr_blocks", null)),
		tfplan.as_array(object.get(block, "ipv6_cidr_blocks", null)),
	),
	"protocol": block.protocol,
	"ports": network.port_range(object.get(block, "from_port", null), object.get(block, "to_port", null)),
}

_aws_world_ingress contains rule if {
	some rule in _aws_ingress
	network.open_to_world(rule.cidrs)
}

_aws_all_ports(rule) if network.all_protocols(rule.protocol)

_aws_all_ports(rule) if {
	network.tcp(rule.protocol)
	network.full_range(rule.ports)
}

# METADATA
# title: Security groups must not open every port to the internet
# description: Ingress from 0.0.0.0/0 or ::/0 must not allow all protocols or the full TCP port range.
deny contains violation if {
	some rule in _aws_world_ingress
	_aws_all_ports(rule)
	violation := tfplan.violation(
		"aws_sg_all_ports_open_to_internet",
		rule.address,
		"Security group allows every port from the internet (0.0.0.0/0 or ::/0). Open only the ports the service needs.",
	)
}

# METADATA
# title: Security groups must not open SSH, RDP or database ports to the internet
# description: |
#   Ingress from 0.0.0.0/0 or ::/0 must not reach SSH (22), RDP (3389) or
#   database ports (the `db_ports` input). Each class has its own rule ID so
#   that, for example, a bastion can be exempted for SSH only.
deny contains violation if {
	some rule in _aws_world_ingress
	not _aws_all_ports(rule)
	network.tcp(rule.protocol)
	some check in _aws_port_checks
	matched := [port | some port in check.ports; network.covers_port(rule.ports, port)]
	count(matched) > 0
	violation := tfplan.violation(
		check.rule_id,
		rule.address,
		concat(" ", [
			sprintf(
				"Security group allows %s (port %s) from the internet.",
				[check.service, concat(", ", [format_int(port, 10) | some port in matched])],
			),
			"Restrict the source CIDRs, or reach the host through SSM Session Manager or a VPN.",
		]),
	)
}
