# AWS security baseline: load balancer listeners.
#
# Terrakube requires every bundle to use this package. See terraform/README.md.
package terraform.analysis

import data.terraform.lib.tfplan

_aws_listener_redirects(after) if {
	some action in tfplan.as_array(after.default_action)
	action.type == "redirect"
}

# METADATA
# title: HTTP listeners should redirect to HTTPS
warn contains violation if {
	some rc in tfplan.changed_any({"aws_lb_listener", "aws_alb_listener"})
	after := tfplan.after(rc)
	after.protocol == "HTTP"
	not _aws_listener_redirects(after)
	violation := tfplan.violation(
		"aws_lb_listener_http_without_redirect",
		rc.address,
		"Load balancer listener serves plain HTTP. Make its default action a redirect to HTTPS.",
	)
}
