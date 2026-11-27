# AWS security baseline: EC2 volumes and instance metadata.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.tfplan

# METADATA
# title: EBS volumes should be encrypted
warn contains violation if {
	some rc in tfplan.changed("aws_ebs_volume")
	tfplan.after(rc).encrypted == false
	violation := tfplan.violation(
		"aws_ebs_unencrypted",
		rc.address,
		"EBS volume is not encrypted. Set encrypted = true.",
	)
}

warn contains violation if {
	some rc in tfplan.changed("aws_instance")
	some attribute in ["root_block_device", "ebs_block_device"]
	some device in tfplan.as_array(object.get(tfplan.after(rc), attribute, []))
	device.encrypted == false
	violation := tfplan.violation(
		"aws_ebs_unencrypted",
		rc.address,
		sprintf("Instance %s is not encrypted. Set encrypted = true.", [attribute]),
	)
}

# METADATA
# title: EC2 instances should require IMDSv2
warn contains violation if {
	some rc in tfplan.changed_any({"aws_instance", "aws_launch_template"})
	some options in tfplan.as_array(object.get(tfplan.after(rc), "metadata_options", []))
	options.http_tokens == "optional"
	violation := tfplan.violation(
		"aws_ec2_imdsv2_not_required",
		rc.address,
		"Instance metadata accepts IMDSv1. Set metadata_options.http_tokens = \"required\".",
	)
}
