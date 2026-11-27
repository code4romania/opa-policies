# METADATA
# title: Network helpers
# description: CIDR, protocol and port-range checks shared by the AWS and Azure firewall rules.
package terraform.lib.network

# METADATA
# description: CIDR blocks that match every IPv4 or IPv6 address.
world_cidrs := {"0.0.0.0/0", "::/0"}

# METADATA
# description: Azure source prefixes that match the whole internet, lowercased.
azure_world_sources := {"*", "0.0.0.0/0", "::/0", "internet", "any"}

# METADATA
# description: True when any of `cidrs` matches every address.
open_to_world(cidrs) if {
	some cidr in cidrs
	cidr in world_cidrs
}

# METADATA
# description: True when any of the Azure source `prefixes` matches the whole internet.
azure_open_to_world(prefixes) if {
	some prefix in prefixes
	lower(prefix) in azure_world_sources
}

# METADATA
# description: True for "all protocols" markers ("-1" and "all" on AWS, "*" on Azure).
all_protocols(protocol) if lower(sprintf("%v", [protocol])) in {"-1", "all", "*"}

# METADATA
# description: True for TCP, by name or protocol number.
tcp(protocol) if lower(sprintf("%v", [protocol])) in {"tcp", "6"}

# METADATA
# description: True when `range` ([from, to]) includes `port`.
covers_port(range, port) if {
	range[0] <= port
	port <= range[1]
}

# METADATA
# scope: document
# description: True for protocols that carry TCP traffic (TCP itself or "all protocols").
carries_tcp(protocol) if tcp(protocol)

carries_tcp(protocol) if all_protocols(protocol)

# METADATA
# description: True when `range` ([from, to]) spans every port.
full_range(range) if {
	range[0] <= 1
	range[1] >= 65535
}

# METADATA
# description: |
#   A [from, to] port range from optional bounds. Missing bounds (null when a
#   rule covers all protocols) default to the full range.
port_range(from, to) := [_number_or(from, 0), _number_or(to, 65535)]

_number_or(value, _) := value if is_number(value)

_number_or(value, fallback) := fallback if not is_number(value)

# METADATA
# description: Ports of common database and cache engines that must never face the internet.
default_db_ports := [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017]

# METADATA
# description: Parses Azure NSG port specs ("22", "8000-8100", "*") into [from, to] ranges.
azure_port_ranges(specs) := {range |
	some spec in specs
	range := _azure_port_range(spec)
}

_azure_port_range("*") := [0, 65535]

_azure_port_range(spec) := [to_number(bounds[0]), to_number(bounds[1])] if {
	bounds := split(spec, "-")
	count(bounds) == 2
}

_azure_port_range(spec) := [to_number(spec), to_number(spec)] if {
	spec != "*"
	not contains(spec, "-")
}
