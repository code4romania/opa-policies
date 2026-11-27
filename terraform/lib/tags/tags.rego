# METADATA
# title: Tag helpers
package terraform.lib.tags

# METADATA
# description: The keys from `required` that are absent or empty in `tags` (which may be null).
missing(tags, required) := {key |
	some key in required
	not _present(tags, key)
}

_present(tags, key) if {
	value := tags[key]
	is_string(value)
	value != ""
}
