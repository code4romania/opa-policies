#!/usr/bin/env bash
# End-to-end check. Evaluates every fixture plan against every bundle exactly
# the way Terrakube does (the bundle folder plus lib/, query
# data.terraform.analysis) and compares the rule IDs reported with
# fixtures/<name>/expected.json.
#
# expected.json maps a bundle path to {"deny": [...], "warn": [...]}. "deny"
# also covers soft_mandatory entries. A bundle that is not listed must report
# nothing for that fixture.
set -euo pipefail

cd "$(dirname "$0")/.."

bundles=$(find bundles -name '*.rego' ! -name '*_test.rego' -exec dirname {} \; | sort -u)
failures=0

for fixture in fixtures/*/; do
    fixture=${fixture%/}

    # Catch typos: every bundle named in expected.json must exist.
    for listed in $(jq -r 'keys[]' "$fixture/expected.json"); do
        if ! grep -qx "$listed" <<<"$bundles"; then
            echo "FAIL $fixture: expected.json names unknown bundle $listed"
            failures=$((failures + 1))
        fi
    done

    for bundle in $bundles; do
        actual=$(
            opa eval --data "$bundle" --data lib --input "$fixture/plan.json" --format json 'data.terraform.analysis' |
                jq -c '.result[0].expressions[0].value | {
                    deny: ([(.deny // [])[], (.soft_mandatory // [])[] | .rule_id] | unique),
                    warn: ([(.warn // [])[] | .rule_id] | unique)
                }'
        )
        expected=$(
            jq -c --arg bundle "$bundle" \
                '(.[$bundle] // {}) | {deny: ((.deny // []) | unique), warn: ((.warn // []) | unique)}' \
                "$fixture/expected.json"
        )

        if [[ "$actual" == "$expected" ]]; then
            echo "ok     $fixture    $bundle"
        else
            echo "FAIL $fixture    $bundle"
            echo "             expected: $expected"
            echo "             actual:     $actual"
            failures=$((failures + 1))
        fi
    done
done

if ((failures > 0)); then
    echo "$failures fixture check(s) failed."
    exit 1
fi
