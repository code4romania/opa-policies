# OPA policies

Code for Romania's [Open Policy Agent](https://www.openpolicyagent.org/) policies, written in Rego.

| Directory                           | What it checks                                                                                        | Runs in                     |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------- | --------------------------- |
| [`terraform/`](terraform/README.md) | Terraform plans for AWS and Azure: security baseline, data residency, tagging and destructive changes | Terrakube Policy Governance |

## Conventions

- **One directory per domain.**
  - Each domain has its own `lib/`, bundles, tests, fixtures and README.
  - Lib packages are namespaced under the domain, for example `terraform.lib.tfplan`.
- **Never add a top-level `lib/`.**
  - Terrakube loads `<repo root>/lib` in place of the `lib/` next to a bundle, so it would silently replace `terraform/lib/`.
  - CI fails if one appears.
- **Rego v1 syntax.** Policies target OPA 1.x and are linted with [Regal](https://www.openpolicyagent.org/projects/regal), configured in `.regal/config.yaml`.
- **Tests sit next to the code** as `*_test.rego` files. Every change runs formatting, lint, a strict compile, unit tests and end-to-end fixture checks in CI.

## Getting started

```sh
brew install opa regal jq
make -C terraform
```

See [terraform/README.md](terraform/README.md) for the policy catalog and the Terrakube setup.

## License

[MPL-2.0](LICENSE)
