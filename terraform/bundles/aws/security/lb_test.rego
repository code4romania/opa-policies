package terraform.analysis_test

import data.terraform.analysis
import data.terraform.lib.mock

test_http_listener_forwarding if {
	plan := mock.plan([mock.create("aws_lb_listener", {"protocol": "HTTP", "default_action": [{"type": "forward"}]})])

	mock.rule_ids(analysis.warn) == {"aws_lb_listener_http_without_redirect"} with input as plan
}

test_http_listener_redirecting if {
	plan := mock.plan([mock.create("aws_lb_listener", {"protocol": "HTTP", "default_action": [{"type": "redirect"}]})])

	count(analysis.warn) == 0 with input as plan
}

test_https_listener if {
	plan := mock.plan([mock.create("aws_lb_listener", {"protocol": "HTTPS", "default_action": [{"type": "forward"}]})])

	count(analysis.warn) == 0 with input as plan
}
