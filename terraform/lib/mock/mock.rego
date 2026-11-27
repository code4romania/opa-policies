# METADATA
# title: Test fixtures
# description: |
#   Builders for minimal plan documents used by the unit tests. Terrakube
#   loads lib/ next to every bundle, so these must stay side-effect free.
package terraform.lib.mock

# METADATA
# description: A plan document holding `changes` as its resource_changes.
plan(changes) := {
	"format_version": "1.2",
	"terraform_version": "1.17.2",
	"resource_changes": changes,
}

# METADATA
# description: A change that creates `type` (address `<type>.test`) with planned values `after`.
create(type, after) := change(type, after, ["create"])

# METADATA
# description: A change that updates `type` in place with planned values `after`.
update(type, after) := change(type, after, ["update"])

# METADATA
# description: A change with explicit `actions`, e.g. ["delete"] or ["delete", "create"].
change(type, after, actions) := {
	"address": sprintf("%s.test", [type]),
	"mode": "managed",
	"type": type,
	"name": "test",
	"provider_name": sprintf("registry.terraform.io/hashicorp/%s", [split(type, "_")[0]]),
	"change": {
		"actions": actions,
		"before": null,
		"after": after,
		"after_unknown": {},
	},
}

# METADATA
# description: Returns rc with its after_unknown replaced, to simulate values known only after apply.
with_unknown(rc, after_unknown) := object.union(rc, {"change": {"after_unknown": after_unknown}})

# METADATA
# description: Returns rc renamed to `name`, for plans holding several resources of one type.
named(rc, name) := object.union(rc, {
	"address": sprintf("%s.%s", [rc.type, name]),
	"name": name,
})

# METADATA
# description: The rule IDs of a set of violations.
rule_ids(violations) := {v.rule_id | some v in violations}
