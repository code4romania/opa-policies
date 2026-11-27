# AWS security baseline: S3 public access.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.tfplan

_aws_s3_public_access_settings := [
	"block_public_acls",
	"block_public_policy",
	"ignore_public_acls",
	"restrict_public_buckets",
]

_aws_s3_public_acls := {"public-read", "public-read-write", "authenticated-read"}

_aws_s3_public_grantees := {
	"http://acs.amazonaws.com/groups/global/AllUsers",
	"http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}

# METADATA
# title: S3 public access blocks must be fully enabled
# description: |
#   All four settings of a bucket or account public access block must be
#   true. A bucket that is public on purpose (e.g. website assets) needs a
#   Terrakube exemption for this rule.
deny contains violation if {
	some rc in tfplan.changed_any({"aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"})
	disabled := [setting |
		some setting in _aws_s3_public_access_settings
		tfplan.after(rc)[setting] == false
	]
	count(disabled) > 0
	violation := tfplan.violation(
		"aws_s3_public_access_block_disabled",
		rc.address,
		concat(" ", [
			sprintf("S3 public access block turns off %s.", [concat(", ", disabled)]),
			"Set all four settings to true, or request an exemption for a bucket that is public on purpose.",
		]),
	)
}

# METADATA
# title: S3 bucket ACLs must not grant public access
# description: Canned ACLs and explicit grants must not give access to all (or all authenticated) AWS users.
deny contains violation if {
	some rc in tfplan.changed("aws_s3_bucket_acl")
	acl := tfplan.after(rc).acl
	acl in _aws_s3_public_acls
	violation := tfplan.violation(
		"aws_s3_public_acl",
		rc.address,
		concat(" ", [
			sprintf("S3 bucket ACL %q makes objects public.", [acl]),
			"Use a private ACL and serve public content through CloudFront.",
		]),
	)
}

deny contains violation if {
	some rc in tfplan.changed("aws_s3_bucket_acl")
	some policy in tfplan.as_array(object.get(tfplan.after(rc), "access_control_policy", []))
	some grant in tfplan.as_array(policy.grant)
	some grantee in tfplan.as_array(grant.grantee)
	grantee.uri in _aws_s3_public_grantees
	violation := tfplan.violation(
		"aws_s3_public_acl",
		rc.address,
		concat(" ", [
			sprintf("S3 bucket ACL grants %s to %s.", [grant.permission, grantee.uri]),
			"Remove public grants and serve public content through CloudFront.",
		]),
	)
}
