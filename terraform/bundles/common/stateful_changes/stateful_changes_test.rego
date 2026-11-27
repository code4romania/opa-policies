package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

test_stateful_delete if {
	plan := mock.plan([mock.change("aws_db_instance", null, ["delete"])])

	violations := analysis.deny with input as plan

	{[v.rule_id, v.resource] | some v in violations} == {["stateful_resource_delete", "aws_db_instance.test"]}
}

test_stateful_replace_reports_reason if {
	rc := object.union(
		mock.change("azurerm_postgresql_flexible_server", {}, ["delete", "create"]),
		{"action_reason": "replace_because_cannot_update"},
	)

	violations := analysis.deny with input as mock.plan([rc])

	mock.rule_ids(violations) == {"stateful_resource_replace"}
	some v in violations
	contains(v.message, "(replace_because_cannot_update)")
}

test_stateful_create_before_destroy_replace if {
	plan := mock.plan([mock.change("aws_s3_bucket", {}, ["create", "delete"])])

	mock.rule_ids(analysis.deny) == {"stateful_resource_replace"} with input as plan
}

test_stateful_creates_updates_and_other_types_pass if {
	plan := mock.plan([
		mock.create("aws_db_instance", {}),
		mock.update("aws_s3_bucket", {}),
		mock.change("aws_security_group", null, ["delete"]),
		mock.change("aws_ecs_service", {}, ["delete", "create"]),
	])

	count(analysis.deny) == 0 with input as plan
}

test_stateful_protected_types_input if {
	plan := mock.plan([mock.change("aws_ecs_service", null, ["delete"])])
	inputs := {"protected_types": ["aws_ecs_service"]}

	mock.rule_ids(analysis.deny) == {"stateful_resource_delete"} with input as plan with data.terrakube.inputs as inputs
}
