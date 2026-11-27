# METADATA
# title: Terraform plan helpers
# description: |
#   Helpers for reading the `terraform show -json` plan that Terrakube passes
#   as input. Rules judge only resources a plan creates or updates, and never
#   fail on values that stay unknown until apply.
package terraform.lib.tfplan

# METADATA
# description: Managed resource changes that create or update a resource, replacements included.
changes contains rc if {
	some rc in input.resource_changes
	rc.mode == "managed"
	_creates_or_updates(rc)
}

# METADATA
# description: The changes from `changes` whose resource type is `type`.
changed(type) := {rc | some rc in changes; rc.type == type}

# METADATA
# description: The changes from `changes` whose resource type is in `types`.
changed_any(types) := {rc | some rc in changes; rc.type in types}

_creates_or_updates(rc) if "create" in rc.change.actions

_creates_or_updates(rc) if "update" in rc.change.actions

# METADATA
# description: True when the plan destroys the resource without recreating it.
deletes(rc) if {
	"delete" in rc.change.actions
	not "create" in rc.change.actions
}

# METADATA
# description: True when the plan destroys and recreates the resource, in either order.
replaces(rc) if {
	"delete" in rc.change.actions
	"create" in rc.change.actions
}

# METADATA
# description: The planned values of a change, or an empty object when there are none.
after(rc) := value if {
	value := rc.change.after
	is_object(value)
} else := {}

# METADATA
# description: |
#   True when the value at `path` (keys and indexes below `change.after`) is
#   unknown until apply, either itself or because an enclosing block is.
unknown(rc, path) if {
	some n in numbers.range(1, count(path))

	# The path is dynamic, so it cannot be written as a plain reference.
	# regal ignore:superfluous-object-get
	object.get(rc.change, array.concat(["after_unknown"], array.slice(path, 0, n)), false) == true
}

# METADATA
# description: Wraps a value that may be null, a single item or an array into an array.
as_array(value) := value if {
	is_array(value)
} else := [] if {
	is_null(value)
} else := [value]

# METADATA
# description: True for resources managed by the hashicorp/aws provider.
is_aws(rc) if endswith(rc.provider_name, "/hashicorp/aws")

# METADATA
# description: True for resources managed by the hashicorp/azurerm provider.
is_azurerm(rc) if endswith(rc.provider_name, "/hashicorp/azurerm")

# METADATA
# description: |
#   A violation in the shape Terrakube reads from deny, soft_mandatory and
#   warn. Terrakube matches exemptions on `rule_id`, so keep IDs stable.
violation(rule_id, address, message) := {
	"rule_id": rule_id,
	"resource": address,
	"message": message,
}
