package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

_db(overrides) := mock.create("aws_db_instance", object.union(
	{
		"publicly_accessible": false,
		"storage_encrypted": true,
		"backup_retention_period": 30,
		"deletion_protection": true,
		"replicate_source_db": null,
	},
	overrides,
))

test_rds_compliant if {
	plan := mock.plan([_db({})])

	count(analysis.deny) == 0 with input as plan
	count(analysis.warn) == 0 with input as plan
}

test_rds_publicly_accessible if {
	plan := mock.plan([_db({"publicly_accessible": true})])

	mock.rule_ids(analysis.deny) == {"aws_rds_publicly_accessible"} with input as plan
}

test_rds_unencrypted if {
	explicit := mock.plan([_db({"storage_encrypted": false})])
	mock.rule_ids(analysis.deny) == {"aws_rds_storage_unencrypted"} with input as explicit

	unset := mock.plan([_db({"storage_encrypted": null})])
	mock.rule_ids(analysis.deny) == {"aws_rds_storage_unencrypted"} with input as unset
}

test_rds_cluster_unencrypted if {
	plan := mock.plan([mock.create("aws_rds_cluster", {
		"storage_encrypted": false,
		"backup_retention_period": 7,
		"deletion_protection": true,
	})])

	mock.rule_ids(analysis.deny) == {"aws_rds_storage_unencrypted"} with input as plan
}

test_rds_replica_skips_encryption_and_backups if {
	plan := mock.plan([_db({
		"storage_encrypted": false,
		"backup_retention_period": 0,
		"replicate_source_db": "source-db",
	})])

	count(analysis.deny) == 0 with input as plan
	count(analysis.warn) == 0 with input as plan
}

test_rds_unknown_encryption_is_ignored if {
	after := {"publicly_accessible": false, "backup_retention_period": 30, "deletion_protection": true}
	rc := mock.with_unknown(mock.create("aws_db_instance", after), {"storage_encrypted": true})

	count(analysis.deny) == 0 with input as mock.plan([rc])
}

test_rds_hygiene_warnings if {
	plan := mock.plan([_db({"backup_retention_period": 1, "deletion_protection": false})])

	mock.rule_ids(analysis.warn) == {
		"aws_rds_backup_retention_short",
		"aws_rds_deletion_protection_disabled",
	} with input as plan
}
