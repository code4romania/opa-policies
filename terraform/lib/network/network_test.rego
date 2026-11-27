package terraform.lib.network_test

import data.terraform.lib.network

test_open_to_world if {
	network.open_to_world(["10.0.0.0/8", "0.0.0.0/0"])
	network.open_to_world(["::/0"])
	not network.open_to_world(["10.0.0.0/8"])
	not network.open_to_world([])
}

test_azure_open_to_world if {
	network.azure_open_to_world(["Internet"])
	network.azure_open_to_world(["*"])
	not network.azure_open_to_world(["VirtualNetwork", "10.0.0.0/8"])
}

test_protocols if {
	network.all_protocols("-1")
	network.all_protocols("*")
	network.tcp("tcp")
	network.tcp("Tcp")
	network.tcp("6")
	not network.tcp("udp")
}

test_ports if {
	network.covers_port([20, 30], 22)
	not network.covers_port([80, 443], 22)
	network.full_range([0, 65535])
	network.full_range([1, 65535])
	not network.full_range([22, 22])
}

test_carries_tcp if {
	network.carries_tcp("tcp")
	network.carries_tcp("*")
	network.carries_tcp("-1")
	not network.carries_tcp("udp")
}

test_port_range if {
	network.port_range(22, 22) == [22, 22]
	network.port_range(null, null) == [0, 65535]
}

test_azure_port_ranges if {
	network.azure_port_ranges(["22", "8000-8100", "*"]) == {[22, 22], [8000, 8100], [0, 65535]}
	network.azure_port_ranges([]) == set()
}
