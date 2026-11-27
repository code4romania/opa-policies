package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

test_ebs_volume_unencrypted if {
	plan := mock.plan([mock.create("aws_ebs_volume", {"encrypted": false})])

	mock.rule_ids(analysis.warn) == {"aws_ebs_unencrypted"} with input as plan
}

test_instance_root_device_unencrypted if {
	plan := mock.plan([mock.create("aws_instance", {"root_block_device": [{"encrypted": false}]})])

	mock.rule_ids(analysis.warn) == {"aws_ebs_unencrypted"} with input as plan
}

test_instance_imdsv1_allowed if {
	plan := mock.plan([mock.create("aws_instance", {"metadata_options": [{"http_tokens": "optional"}]})])

	mock.rule_ids(analysis.warn) == {"aws_ec2_imdsv2_not_required"} with input as plan
}

test_launch_template_imdsv1_allowed if {
	plan := mock.plan([mock.create("aws_launch_template", {"metadata_options": [{"http_tokens": "optional"}]})])

	mock.rule_ids(analysis.warn) == {"aws_ec2_imdsv2_not_required"} with input as plan
}

test_instance_compliant_or_unknown if {
	compliant := mock.create("aws_instance", {
		"metadata_options": [{"http_tokens": "required"}],
		"root_block_device": [{"encrypted": true}],
	})
	unknown := mock.with_unknown(
		mock.named(mock.create("aws_instance", {"root_block_device": null}), "unknown"),
		{"root_block_device": true, "metadata_options": true},
	)

	count(analysis.warn) == 0 with input as mock.plan([compliant, unknown])
}
