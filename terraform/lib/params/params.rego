# METADATA
# title: Policy set parameters
# description: |
#   Terrakube exposes the inputs configured on a policy set as
#   `data.terrakube.inputs.<name>`, parsed as JSON when the value is valid
#   JSON. Rules read their tunables through `get` so every default lives in
#   code and can still be overridden per policy set.
package terraform.lib.params

# METADATA
# description: The policy set input `name`, or `fallback` when the policy set does not define it.
get(name, fallback) := value if {
	value := data.terrakube.inputs[name]
} else := fallback
