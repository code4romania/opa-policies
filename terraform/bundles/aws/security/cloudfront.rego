# AWS security baseline: CloudFront viewer transport.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.tfplan

_aws_cloudfront_modern_tls(version) if startswith(version, "TLSv1.2")

_aws_cloudfront_modern_tls(version) if startswith(version, "TLSv1.3")

# METADATA
# title: CloudFront should not serve viewers over plain HTTP
warn contains violation if {
	some rc in tfplan.changed("aws_cloudfront_distribution")
	after := tfplan.after(rc)
	behaviors := array.concat(
		tfplan.as_array(object.get(after, "default_cache_behavior", [])),
		tfplan.as_array(object.get(after, "ordered_cache_behavior", [])),
	)
	some behavior in behaviors
	behavior.viewer_protocol_policy == "allow-all"
	violation := tfplan.violation(
		"aws_cloudfront_insecure_viewer_protocol",
		rc.address,
		sprintf(
			"CloudFront serves %s over plain HTTP. Set viewer_protocol_policy to redirect-to-https or https-only.",
			[object.get(behavior, "path_pattern", "the default cache behavior")],
		),
	)
}

# METADATA
# title: CloudFront should require TLS 1.2 or newer
warn contains violation if {
	some rc in tfplan.changed("aws_cloudfront_distribution")
	some certificate in tfplan.as_array(object.get(tfplan.after(rc), "viewer_certificate", []))
	certificate.cloudfront_default_certificate != true
	version := certificate.minimum_protocol_version
	is_string(version)
	not _aws_cloudfront_modern_tls(version)
	violation := tfplan.violation(
		"aws_cloudfront_tls_outdated",
		rc.address,
		sprintf("CloudFront accepts %s. Set minimum_protocol_version to TLSv1.2_2021 or newer.", [version]),
	)
}
