package terraform.lib.tfplan_test

import data.terraform.lib.mock
import data.terraform.lib.tfplan

test_changes_cover_creates_updates_and_replacements if {
	plan := mock.plan([
		mock.named(mock.create("aws_s3_bucket", {}), "created"),
		mock.named(mock.update("aws_s3_bucket", {}), "updated"),
		mock.named(mock.change("aws_s3_bucket", {}, ["delete", "create"]), "replaced"),
		mock.named(mock.change("aws_s3_bucket", null, ["delete"]), "deleted"),
		mock.named(mock.change("aws_s3_bucket", {}, ["no-op"]), "unchanged"),
		object.union(mock.named(mock.create("aws_iam_policy_document", {}), "data"), {"mode": "data"}),
	])

	addresses := {rc.address | some rc in tfplan.changes} with input as plan

	addresses == {"aws_s3_bucket.created", "aws_s3_bucket.updated", "aws_s3_bucket.replaced"}
}

test_changed_filters_by_type if {
	plan := mock.plan([mock.create("aws_s3_bucket", {}), mock.create("aws_instance", {})])

	types := {rc.type | some rc in tfplan.changed("aws_instance")} with input as plan
	types == {"aws_instance"}

	all_types := {rc.type | some rc in tfplan.changed_any({"aws_instance", "aws_s3_bucket"})} with input as plan
	all_types == {"aws_instance", "aws_s3_bucket"}
}

test_deletes_and_replaces if {
	tfplan.deletes(mock.change("aws_s3_bucket", null, ["delete"]))
	not tfplan.deletes(mock.change("aws_s3_bucket", {}, ["delete", "create"]))

	tfplan.replaces(mock.change("aws_s3_bucket", {}, ["delete", "create"]))
	tfplan.replaces(mock.change("aws_s3_bucket", {}, ["create", "delete"]))
	not tfplan.replaces(mock.change("aws_s3_bucket", null, ["delete"]))
}

test_after_defaults_to_empty_object if {
	tfplan.after(mock.create("aws_s3_bucket", {"bucket": "b"})) == {"bucket": "b"}
	tfplan.after(mock.change("aws_s3_bucket", null, ["delete"])) == {}
}

test_unknown_matches_value_and_enclosing_block if {
	rc := mock.with_unknown(mock.create("aws_instance", {}), {
		"arn": true,
		"root_block_device": true,
		"metadata_options": [{"http_tokens": true, "http_endpoint": false}],
	})

	tfplan.unknown(rc, ["arn"])
	tfplan.unknown(rc, ["root_block_device", 0, "encrypted"])
	tfplan.unknown(rc, ["metadata_options", 0, "http_tokens"])
	not tfplan.unknown(rc, ["metadata_options", 0, "http_endpoint"])
	not tfplan.unknown(rc, ["ami"])
}

test_as_array if {
	tfplan.as_array(null) == []
	tfplan.as_array("a") == ["a"]
	tfplan.as_array(["a", "b"]) == ["a", "b"]
	tfplan.as_array({"a": 1}) == [{"a": 1}]
}

test_provider_detection if {
	tfplan.is_aws(mock.create("aws_s3_bucket", {}))
	tfplan.is_azurerm(mock.create("azurerm_storage_account", {}))
	not tfplan.is_aws(mock.create("azurerm_storage_account", {}))
}

test_violation_shape if {
	tfplan.violation("rule", "aws_s3_bucket.test", "message") == {
		"rule_id": "rule",
		"resource": "aws_s3_bucket.test",
		"message": "message",
	}
}
