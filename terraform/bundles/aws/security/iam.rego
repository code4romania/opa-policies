# AWS security baseline: administrator access in IAM.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.tfplan

_aws_policy_types := {
	"aws_iam_policy",
	"aws_iam_role_policy",
	"aws_iam_user_policy",
	"aws_iam_group_policy",
}

_aws_attachment_types := {
	"aws_iam_policy_attachment",
	"aws_iam_role_policy_attachment",
	"aws_iam_user_policy_attachment",
	"aws_iam_group_policy_attachment",
}

# Policy documents as [address, JSON string]. Documents unknown at plan time are absent.
_aws_policy_documents contains [rc.address, document] if {
	some rc in tfplan.changed_any(_aws_policy_types)
	document := tfplan.after(rc).policy
}

_aws_policy_documents contains [rc.address, block.policy] if {
	some rc in tfplan.changed("aws_iam_role")
	some block in tfplan.as_array(object.get(tfplan.after(rc), "inline_policy", []))
}

_aws_statements(document) := tfplan.as_array(json.unmarshal(document).Statement) if {
	is_string(document)
	json.is_valid(document)
}

_aws_wildcard(value) if {
	some item in tfplan.as_array(value)
	item in {"*", "*:*"}
}

_aws_admin_policy_arn(arn) if regex.match(`^arn:aws[a-z-]*:iam::aws:policy/AdministratorAccess$`, arn)

# METADATA
# title: IAM policies must not grant every action on every resource
deny contains violation if {
	some [address, document] in _aws_policy_documents
	some statement in _aws_statements(document)
	statement.Effect == "Allow"
	_aws_wildcard(statement.Action)
	_aws_wildcard(statement.Resource)
	violation := tfplan.violation(
		"aws_iam_policy_full_admin",
		address,
		"IAM policy allows every action (*) on every resource (*). Grant only the actions and resources the principal needs.",
	)
}

# METADATA
# title: The AdministratorAccess managed policy must not be attached
deny contains violation if {
	some rc in tfplan.changed_any(_aws_attachment_types)
	_aws_admin_policy_arn(tfplan.after(rc).policy_arn)
	violation := tfplan.violation(
		"aws_iam_admin_policy_attached",
		rc.address,
		"AdministratorAccess is attached. Attach a policy scoped to what the principal needs.",
	)
}

deny contains violation if {
	some rc in tfplan.changed("aws_iam_role")
	some arn in tfplan.as_array(object.get(tfplan.after(rc), "managed_policy_arns", []))
	_aws_admin_policy_arn(arn)
	violation := tfplan.violation(
		"aws_iam_admin_policy_attached",
		rc.address,
		"AdministratorAccess is attached. Attach a policy scoped to what the principal needs.",
	)
}
