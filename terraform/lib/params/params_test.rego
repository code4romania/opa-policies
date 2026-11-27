package terraform.lib.params_test

import data.terraform.lib.params

test_get_falls_back_without_inputs if {
	params.get("required_tags", ["app"]) == ["app"]
}

test_get_reads_policy_set_inputs if {
	value := params.get("required_tags", ["app"]) with data.terrakube.inputs as {"required_tags": ["team"]}
	value == ["team"]
}
