package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

_policy(statement) := json.marshal({"Version": "2012-10-17", "Statement": statement})

test_iam_full_admin_statement_object if {
	policy := _policy({"Effect": "Allow", "Action": "*", "Resource": "*"})
	plan := mock.plan([mock.create("aws_iam_policy", {"policy": policy})])

	mock.rule_ids(analysis.deny) == {"aws_iam_policy_full_admin"} with input as plan
}

test_iam_full_admin_statement_list if {
	policy := _policy([
		{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["*"]},
		{"Effect": "Allow", "Action": ["*:*"], "Resource": ["*"]},
	])
	plan := mock.plan([mock.create("aws_iam_role_policy", {"policy": policy})])

	mock.rule_ids(analysis.deny) == {"aws_iam_policy_full_admin"} with input as plan
}

test_iam_full_admin_inline_role_policy if {
	policy := _policy({"Effect": "Allow", "Action": "*", "Resource": "*"})
	plan := mock.plan([mock.create("aws_iam_role", {"inline_policy": [{"name": "admin", "policy": policy}]})])

	mock.rule_ids(analysis.deny) == {"aws_iam_policy_full_admin"} with input as plan
}

test_iam_scoped_or_deny_statements_pass if {
	scoped := _policy({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
	deny := _policy({"Effect": "Deny", "Action": "*", "Resource": "*"})
	plan := mock.plan([
		mock.create("aws_iam_policy", {"policy": scoped}),
		mock.named(mock.create("aws_iam_policy", {"policy": deny}), "deny"),
		mock.named(mock.create("aws_iam_policy", {"policy": "not json"}), "invalid"),
	])

	count(analysis.deny) == 0 with input as plan
}

test_iam_admin_policy_attached if {
	plan := mock.plan([
		mock.create("aws_iam_role_policy_attachment", {"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}),
		mock.create("aws_iam_role", {"managed_policy_arns": ["arn:aws:iam::aws:policy/AdministratorAccess"]}),
	])

	violations := analysis.deny with input as plan

	{[v.rule_id, v.resource] | some v in violations} == {
		["aws_iam_admin_policy_attached", "aws_iam_role_policy_attachment.test"],
		["aws_iam_admin_policy_attached", "aws_iam_role.test"],
	}
}

test_iam_other_managed_policy_passes if {
	after := {"policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}

	count(analysis.deny) == 0 with input as mock.plan([mock.create("aws_iam_role_policy_attachment", after)])
}
