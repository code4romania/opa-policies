# METADATA
# title: Terraform configuration helpers
# description: |
#   Helpers for the `configuration` section of a plan: provider
#   configurations, the values of their arguments, and the configuration
#   block behind each resource change.
package terraform.lib.config

# METADATA
# description: Provider configurations for provider `name` (e.g. "aws"), keyed by provider_config_key.
provider_configs(name) := {key: cfg |
	some key, cfg in input.configuration.provider_config
	cfg.name == name
}

# METADATA
# description: |
#   The values a provider configuration argument can take. Constants are
#   returned as-is and root-module variables are resolved from the plan's
#   variable values; every referenced variable counts, so
#   `try(var.a, var.b)` yields both. Locals, module variables and other
#   expressions cannot be resolved from a plan and yield an empty set.
provider_argument_values(cfg, argument) := {expr.constant_value} if {
	expr := cfg.expressions[argument]
	"constant_value" in object.keys(expr)
	expr.constant_value != null
} else := {value |
	not cfg.module_address
	some ref in object.get(cfg.expressions, [argument, "references"], [])
	startswith(ref, "var.")
	value := input.variables[substring(ref, 4, -1)].value
	is_string(value)
}

# METADATA
# description: The configuration block (expressions, provider_config_key, ...) behind a resource change.
resource(rc) := block if {
	some block in object.get(_module(rc), "resources", [])
	block.mode == rc.mode
	block.type == rc.type
	block.name == rc.name
}

# METADATA
# description: The provider_config_key a resource change was planned with.
provider_config_key(rc) := resource(rc).provider_config_key

_module(rc) := input.configuration.root_module if not rc.module_address

# module.a["x"].module.b[0] -> root_module.module_calls.a.module.module_calls.b.module
_module(rc) := object.get(input.configuration.root_module, path, {}) if {
	calls := regex.find_all_string_submatch_n(`module\.([^.\[]+)`, rc.module_address, -1)
	path := [step | some call in calls; some step in ["module_calls", call[1], "module"]]
}
