#!/usr/bin/env bash
# Regenerates fixtures/*/plan.json from fixtures/*/main.tf with a real
# `terraform plan`. The AWS providers in the fixtures use mock credentials and
# skip every API call, so this runs offline (apart from `terraform init`
# downloading providers). Fixtures without a main.tf are hand-written and left
# untouched.
set -euo pipefail

cd "$(dirname "$0")/.."

# Never let real credentials from the caller's shell reach the plan.
unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_REGION AWS_DEFAULT_REGION

for dir in fixtures/*/; do
	dir=${dir%/}
	[[ -f "$dir/main.tf" ]] || continue

	echo "==> $dir"
	terraform -chdir="$dir" init -input=false >/dev/null
	terraform -chdir="$dir" plan -input=false -refresh=false -lock=false -out=tfplan >/dev/null
	# Drop the timestamp and sort relevant_attributes (emitted in random order)
	# so regenerating an unchanged fixture produces no diff.
	terraform -chdir="$dir" show -json tfplan |
		jq 'del(.timestamp) | if .relevant_attributes then .relevant_attributes |= sort_by(.resource, (.attribute | tostring)) end' \
			>"$dir/plan.json"
	rm -f "$dir/tfplan"
done
