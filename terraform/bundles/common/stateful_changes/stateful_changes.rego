# Destructive changes to stateful resources.
#
# Attach this bundle as a SOFT_MANDATORY policy set: a plan that destroys or
# replaces one of these resources waits for a human to approve the override.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.params
import data.terraform.lib.tfplan

_default_protected_types := [
	# AWS
	"aws_cognito_user_pool",
	"aws_db_instance",
	"aws_dynamodb_table",
	"aws_ebs_volume",
	"aws_ecr_repository",
	"aws_efs_file_system",
	"aws_elasticache_cluster",
	"aws_elasticache_replication_group",
	"aws_kms_key",
	"aws_rds_cluster",
	"aws_route53_zone",
	"aws_s3_bucket",
	"aws_secretsmanager_secret",
	# Azure
	"azurerm_key_vault",
	"azurerm_mssql_database",
	"azurerm_mysql_flexible_server",
	"azurerm_postgresql_flexible_server",
	"azurerm_postgresql_flexible_server_database",
	"azurerm_storage_account",
	"azurerm_storage_container",
]

_protected_types := params.get("protected_types", _default_protected_types)

_protected_changes contains rc if {
	some rc in input.resource_changes
	rc.mode == "managed"
	rc.type in _protected_types
}

# METADATA
# title: Destroying a stateful resource needs approval
deny contains violation if {
	some rc in _protected_changes
	tfplan.deletes(rc)
	violation := tfplan.violation(
		"stateful_resource_delete",
		rc.address,
		sprintf("%s holds data and would be destroyed. Confirm this is intended and that a backup exists.", [rc.address]),
	)
}

# METADATA
# title: Replacing a stateful resource needs approval
# description: A replacement destroys the existing resource and its data before (or after) creating a new one.
deny contains violation if {
	some rc in _protected_changes
	tfplan.replaces(rc)
	violation := tfplan.violation(
		"stateful_resource_replace",
		rc.address,
		sprintf(
			"%s holds data and would be replaced%s. Check which argument forces the replacement and whether the data survives.",
			[rc.address, _replace_reason(rc)],
		),
	)
}

_replace_reason(rc) := sprintf(" (%s)", [rc.action_reason]) if is_string(rc.action_reason)

else := ""
