package terraform.lib.tags_test

import data.terraform.lib.tags

test_missing if {
	tags.missing({"app": "web", "env": ""}, ["app", "env", "team"]) == {"env", "team"}
	tags.missing({"app": "web", "env": "production"}, ["app", "env"]) == set()
	tags.missing(null, ["app"]) == {"app"}
}
