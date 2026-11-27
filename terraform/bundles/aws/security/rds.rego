# AWS security baseline: RDS exposure, encryption and recoverability.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.tfplan

_aws_rds_min_backup_days := 7

_aws_rds_replica(after) if {
	is_string(after.replicate_source_db)
	after.replicate_source_db != ""
}

# METADATA
# title: RDS databases must not be publicly accessible
deny contains violation if {
	some rc in tfplan.changed_any({"aws_db_instance", "aws_rds_cluster_instance"})
	tfplan.after(rc).publicly_accessible == true
	violation := tfplan.violation(
		"aws_rds_publicly_accessible",
		rc.address,
		"RDS database is publicly accessible. Set publicly_accessible = false and reach it from inside the VPC.",
	)
}

# METADATA
# title: RDS storage must be encrypted
# description: Applies to instances and clusters. Read replicas inherit encryption from their source and are skipped.
deny contains violation if {
	some rc in tfplan.changed_any({"aws_db_instance", "aws_rds_cluster"})
	after := tfplan.after(rc)
	after.storage_encrypted != true
	not _aws_rds_replica(after)
	violation := tfplan.violation(
		"aws_rds_storage_unencrypted",
		rc.address,
		concat(" ", [
			"RDS storage is not encrypted. Set storage_encrypted = true.",
			"On an existing database this forces a replacement, so migrate through an encrypted snapshot.",
		]),
	)
}

# METADATA
# title: RDS backups should be kept for at least 7 days
warn contains violation if {
	some rc in tfplan.changed_any({"aws_db_instance", "aws_rds_cluster"})
	after := tfplan.after(rc)
	not _aws_rds_replica(after)
	is_number(after.backup_retention_period)
	after.backup_retention_period < _aws_rds_min_backup_days
	violation := tfplan.violation(
		"aws_rds_backup_retention_short",
		rc.address,
		sprintf(
			"RDS keeps backups for %d day(s). Keep them for at least %d days.",
			[after.backup_retention_period, _aws_rds_min_backup_days],
		),
	)
}

# METADATA
# title: RDS databases should have deletion protection
warn contains violation if {
	some rc in tfplan.changed_any({"aws_db_instance", "aws_rds_cluster"})
	tfplan.after(rc).deletion_protection != true
	violation := tfplan.violation(
		"aws_rds_deletion_protection_disabled",
		rc.address,
		"RDS deletion protection is off. Set deletion_protection = true.",
	)
}
