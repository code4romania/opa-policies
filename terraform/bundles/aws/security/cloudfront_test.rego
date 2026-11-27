package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

_distribution(policy, certificate) := mock.create("aws_cloudfront_distribution", {
	"default_cache_behavior": [{"viewer_protocol_policy": policy}],
	"ordered_cache_behavior": [],
	"viewer_certificate": [certificate],
})

_acm_certificate(version) := {"cloudfront_default_certificate": null, "minimum_protocol_version": version}

test_cloudfront_compliant if {
	plan := mock.plan([_distribution("redirect-to-https", _acm_certificate("TLSv1.2_2021"))])

	count(analysis.warn) == 0 with input as plan
}

test_cloudfront_allow_all if {
	plan := mock.plan([_distribution("allow-all", _acm_certificate("TLSv1.2_2021"))])

	mock.rule_ids(analysis.warn) == {"aws_cloudfront_insecure_viewer_protocol"} with input as plan
}

test_cloudfront_ordered_behavior_allow_all if {
	rc := mock.create("aws_cloudfront_distribution", {
		"default_cache_behavior": [{"viewer_protocol_policy": "https-only"}],
		"ordered_cache_behavior": [{"path_pattern": "/media/*", "viewer_protocol_policy": "allow-all"}],
	})

	violations := analysis.warn with input as mock.plan([rc])

	mock.rule_ids(violations) == {"aws_cloudfront_insecure_viewer_protocol"}
	some v in violations
	contains(v.message, "/media/*")
}

test_cloudfront_outdated_tls if {
	plan := mock.plan([_distribution("https-only", _acm_certificate("TLSv1_2016"))])

	mock.rule_ids(analysis.warn) == {"aws_cloudfront_tls_outdated"} with input as plan
}

test_cloudfront_default_certificate_ignores_tls_version if {
	certificate := {"cloudfront_default_certificate": true, "minimum_protocol_version": "TLSv1"}

	count(analysis.warn) == 0 with input as mock.plan([_distribution("https-only", certificate)])
}
