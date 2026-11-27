# Terraform policies

These [Open Policy Agent](https://www.openpolicyagent.org/) policies check Terraform plans before they are applied. Terrakube runs them through its Policy Governance feature, which needs Terrakube 2.34.0 or later.

They cover AWS and Azure (azurerm) in four areas:

- **Security baseline.** Public exposure, encryption and admin access.
- **Data residency.** Resources stay in allowed regions.
- **Tagging.** Required tags are present.
- **Stateful changes.** Destroying or replacing a resource that holds data needs a human to approve it.

## How Terrakube runs these policies

A Terrakube policy set points at one folder of this repo. For every plan, Terrakube runs:

```sh
opa eval --data <policy set folder> --data <lib dir> [--data <policy set inputs>] \
  --input plan.json --format json data.terraform.analysis
```

This has some consequences for how the repo is laid out:

- **One folder is one bundle is one policy set.** Every bundle must use `package terraform.analysis`. Bundles are evaluated one at a time, so they can share that package name without clashing.
- **The input is the raw `terraform show -json` plan.** Rules read `input.resource_changes`, `input.configuration` and `input.variables`.
- **Terrakube reads three rule sets.** Each entry is a `{rule_id, resource, message}` object.
  - `deny` and `soft_mandatory` both count as violations. The policy set's enforcement level decides what happens:
    - `HARD_MANDATORY` fails the run.
    - `SOFT_MANDATORY` stops it at *Waiting approval* until an override.
    - `ADVISORY` only logs them.
  - `warn` is always advisory, whatever the level.
- **Shared helpers live in `lib/`.**
  - Terrakube first looks for a `lib/` at the repo root. If there is none, it uses the nearest `lib/` above the bundle folder, which here is `terraform/lib/`.
  - So the repo must never have a top-level `lib/`. CI enforces this.
- **Terrakube loads every file in the bundle folder.** This includes `.json` and `.yaml` files, which would become `data`. Keep fixtures and other data out of `bundles/`. The `_test.rego` files there are harmless.
- **Exemptions match on the policy set and the `rule_id`.** Each exemption carries a ticket reference and an optional expiry. That is why every check has its own stable rule ID: an exemption for one check cannot hide another.

## Layout

```
terraform/
├── lib/                       shared helpers, package terraform.lib.<name>
│   ├── tfplan/                resource changes: changed(type), after(rc), unknown(rc, path), violation(...)
│   ├── config/                provider configurations, argument values, resource → provider mapping
│   ├── params/                policy set inputs with in-code defaults
│   ├── network/               CIDR, protocol and port-range checks
│   ├── tags/                  missing required tags
│   └── mock/                  plan builders for unit tests
├── bundles/                   one folder per Terrakube policy set, all `package terraform.analysis`
│   ├── aws/security/
│   ├── azure/security/
│   └── common/{regions,tagging,stateful_changes}/
├── fixtures/                  end-to-end plans and the rule IDs each bundle must report for them
├── scripts/
│   ├── check-fixtures.sh      runs every fixture through every bundle the way Terrakube does
│   └── generate-fixtures.sh   regenerates the AWS fixture plans with Terraform
└── Makefile
```

## Policy sets

Create one policy set per bundle. Every policy set uses the same settings:

- **Repository:** this repo.
- **Branch:** `main`.
- **OPA version:** `1.23.0`. Keep it in sync with `.github/workflows/terraform-policies.yml`. The policies use Rego v1 syntax, so the OPA version must be 1.x.
- **Attachment:** global, for the whole organization.

| Policy set | Folder | Enforcement level | Why |
|---|---|---|---|
| `terraform-aws-security` | `terraform/bundles/aws/security` | `HARD_MANDATORY` | Critical security rules block. Hygiene checks are `warn`. |
| `terraform-azure-security` | `terraform/bundles/azure/security` | `HARD_MANDATORY` | Same split as AWS. |
| `terraform-regions` | `terraform/bundles/common/regions` | `HARD_MANDATORY` | Data residency. Set it to `ADVISORY` if you would rather report than block. |
| `terraform-stateful-changes` | `terraform/bundles/common/stateful_changes` | `SOFT_MANDATORY` | Destroying data needs someone to approve it, not a code change. |
| `terraform-tagging` | `terraform/bundles/common/tagging` | `ADVISORY` | Reported, never blocking. |

Bundles report blocking findings with `deny`, so moving a bundle between tiers is a Terrakube setting, not a code change. Terrakube also supports a *shadow* enforcement level. Use it to watch what a stricter level would block before switching.

## Rules

Rules only judge resources the plan **creates or updates**. Untouched resources never fail, so existing infrastructure is only checked when it changes. A value that stays unknown until apply never fails a rule.

### `bundles/aws/security`

| Rule ID | Set | Checks |
|---|---|---|
| `aws_s3_public_access_block_disabled` | deny | Any of the four bucket or account public access block settings is `false`. |
| `aws_s3_public_acl` | deny | A bucket ACL is `public-read`, `public-read-write` or `authenticated-read`, or grants to AllUsers or AuthenticatedUsers. |
| `aws_sg_ssh_open_to_internet` | deny | Ingress from `0.0.0.0/0` or `::/0` reaches port 22. |
| `aws_sg_rdp_open_to_internet` | deny | The same, for port 3389. |
| `aws_sg_db_port_open_to_internet` | deny | The same, for a database port (the `db_ports` input). |
| `aws_sg_all_ports_open_to_internet` | deny | The same, for all protocols or the full TCP range. |
| `aws_rds_publicly_accessible` | deny | `publicly_accessible = true` on a DB instance or cluster instance. |
| `aws_rds_storage_unencrypted` | deny | `storage_encrypted` is not `true` on a DB instance (replicas skipped) or cluster. |
| `aws_iam_policy_full_admin` | deny | A policy statement allows `*` actions on `*` resources. This covers managed, inline and role `inline_policy` policies. |
| `aws_iam_admin_policy_attached` | deny | AdministratorAccess is attached, or listed in `managed_policy_arns`. |
| `aws_rds_backup_retention_short` | warn | Backups are kept for fewer than 7 days. |
| `aws_rds_deletion_protection_disabled` | warn | `deletion_protection` is off. |
| `aws_cloudfront_insecure_viewer_protocol` | warn | A cache behavior uses `viewer_protocol_policy = "allow-all"`. |
| `aws_cloudfront_tls_outdated` | warn | `minimum_protocol_version` is older than TLS 1.2 on a custom certificate. |
| `aws_ebs_unencrypted` | warn | An EBS volume or instance block device sets `encrypted = false`. |
| `aws_ec2_imdsv2_not_required` | warn | `metadata_options.http_tokens = "optional"` on an instance or launch template. |
| `aws_lb_listener_http_without_redirect` | warn | An HTTP listener's default action is not a redirect. |

The security group rules cover inline `ingress` blocks, `aws_security_group_rule` and `aws_vpc_security_group_ingress_rule`.

### `bundles/azure/security`

| Rule ID | Set | Checks |
|---|---|---|
| `azure_storage_container_public` | deny | `container_access_type` is `blob` or `container`. |
| `azure_postgresql_firewall_open_to_internet` | deny | A firewall rule spans `0.0.0.0` to `255.255.255.255`. |
| `azure_nsg_ssh_open_to_internet` | deny | An inbound allow rule from `*`, `Internet`, `Any` or `0.0.0.0/0` reaches port 22. |
| `azure_nsg_rdp_open_to_internet` | deny | The same, for port 3389. |
| `azure_nsg_db_port_open_to_internet` | deny | The same, for a database port (the `db_ports` input). |
| `azure_nsg_all_ports_open_to_internet` | deny | The same, for every port. |
| `azure_storage_https_only_disabled` | warn | A storage account accepts plain HTTP. |
| `azure_storage_tls_outdated` | warn | `min_tls_version` is `TLS1_0` or `TLS1_1`. |
| `azure_app_service_https_only_disabled` | warn | A web or function app sets `https_only = false`. |
| `azure_app_service_tls_outdated` | warn | `site_config.minimum_tls_version` is `1.0` or `1.1`. |
| `azure_app_service_ftps_allowed` | warn | `site_config.ftps_state = "AllAllowed"`. |
| `azure_postgresql_allow_azure_services` | warn | A `0.0.0.0` to `0.0.0.0` firewall rule admits all Azure services, other tenants included. |

The NSG rules cover inline `security_rule` blocks and `azurerm_network_security_rule`.

### `bundles/common/regions`

| Rule ID | Set | Checks |
|---|---|---|
| `region_aws_provider_not_allowed` | deny | An `aws` provider's region is not in `allowed_aws_regions`. Aliased providers may also use `global_aws_regions`. |
| `region_aws_resource_not_allowed` | deny | One of two cases:<br>- A regional resource is created through an aliased provider in a global region (provider v5).<br>- A resource's own `region` argument is not allowed for its type (provider v6). |
| `region_aws_provider_unresolved` | warn | A provider region comes from a local, a module variable or the environment, so it cannot be checked. |
| `region_azure_location_not_allowed` | deny | `location` is not in `allowed_azure_locations`. `global` is always allowed. |

Region values are read from literals and root-module variables. Global types (`aws_acm_*`, `aws_cloudfront_*`, `aws_iam_*`, `aws_route53_*`, `aws_shield_*`, `aws_wafv2_*`) may use a global region.

### `bundles/common/tagging`

| Rule ID | Set | Checks |
|---|---|---|
| `tags_aws_missing_required` | deny | `tags_all` (resource tags plus provider `default_tags`) lacks a required tag. When the provider has no `default_tags`, the resource's own `tags` are checked. |
| `tags_azure_missing_required` | deny | `tags` lacks a required tag. azurerm has no provider-level default tags. |

### `bundles/common/stateful_changes`

| Rule ID | Set | Checks |
|---|---|---|
| `stateful_resource_delete` | deny | A protected type is destroyed. |
| `stateful_resource_replace` | deny | A protected type is replaced. The message shows Terraform's `action_reason`. |

The default protected types are:
- **AWS:** RDS instances and clusters, S3 buckets, DynamoDB, EBS, EFS, ElastiCache, ECR, KMS keys, Secrets Manager secrets, Cognito user pools and Route53 zones.
- **azurerm:** PostgreSQL, MySQL and MSSQL databases, storage accounts and containers, and Key Vaults.

## Policy set inputs

Every tunable has a default in code. A policy set can override it with a Terrakube input, which Rego reads as `data.terrakube.inputs.<name>`. Write the values as JSON.

| Input | Default | Used by |
|---|---|---|
| `allowed_aws_regions` | `["eu-central-1", "eu-west-1"]` | regions |
| `global_aws_regions` | `["us-east-1"]` | regions |
| `allowed_azure_locations` | `["northeurope", "westeurope"]` | regions |
| `required_tags` | `["app", "env"]` | tagging |
| `db_ports` | `[1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017]` | aws/security, azure/security |
| `protected_types` | the list in `stateful_changes.rego` (it replaces the default, it does not extend it) | stateful_changes |

## Rolling out

Some existing setups break `deny` rules on purpose. Before attaching the policy sets, give each one a Terrakube exemption with a ticket reference:

| Rule ID | Where | Why |
|---|---|---|
| `aws_sg_ssh_open_to_internet` | Bastion security groups in the app repos built from the shared template: rezultatevot, one-roof, redirectioneaza and others | `ec2_bastion.tf` opens port 22 to `0.0.0.0/0`. SSM Session Manager would remove the need. |
| `aws_s3_public_access_block_disabled` | rezultatevot (`service_app.tf`) and terraform-ngohub (`service_ngohub.tf`, `service_vic.tf`) | Public asset buckets. |
| `azure_storage_container_public` | terraform-azure-website-factory (`storage.tf`) | A `blob` container for public media. |

These advisory findings are expected:
- `azure_postgresql_allow_azure_services` in terraform-azure-website-factory.
- `tags_aws_missing_required` in terraform-ngohub, which tags with `Environment` instead of `env`.

The exemptions only matter once a plan touches those resources. Rules ignore resources the plan does not change.

## Working locally

Install the tools. Use the same versions as CI:
- OPA 1.23.0
- [Regal](https://www.openpolicyagent.org/projects/regal) 0.43.0
- `jq`
- Terraform, only to regenerate fixtures

```sh
brew install opa regal jq
```

```sh
make            # everything CI runs
make fmt        # format with opa fmt
make lint       # Regal, from the repo root so .regal/config.yaml applies
make check      # compile each bundle with lib/, strict mode
make test       # unit tests, each bundle on its own with lib/
make fixtures-check
```

To check a real plan the way Terrakube does:

```sh
terraform plan -out=tfplan && terraform show -json tfplan > plan.json
opa eval --data bundles/aws/security --data lib --input plan.json --format pretty data.terraform.analysis
```

## Writing a rule

1. Put it in the bundle whose enforcement level fits.
   - Use `deny` for findings that should follow the policy set's level.
   - Use `warn` for findings that must never block.
2. Give it a new rule ID: `<scope>_<service>_<check>`, lowercase with underscores.
   - Never reuse or rename an ID. Exemptions point at it.
   - Split checks that people may need to exempt separately.
3. Start from `tfplan.changed(type)` or `tfplan.changed_any(types)`, so only created and updated resources are judged.
   - Compare against the bad value explicitly (`== false`, `== "allow-all"`). That way, values that are unknown at plan time and missing from `after` cannot fail the rule.
4. Build the result with `tfplan.violation(rule_id, address, message)`. The message should say what is wrong and how to fix it.
5. Add a `# METADATA` block with a `title` above the rule. Do **not** add package-level metadata: several files share the package, and OPA rejects a package annotation declared twice.
6. Prefix helper rules with the file's scope (`_aws_…`, `_azure_…`). All files in a bundle share one package, and lint runs over all bundles together.
7. Read tunables through `params.get(name, default)` and document them in the inputs table above.
8. Write unit tests in `<file>_test.rego`, `package terraform.analysis_test`. Build inputs with `data.terraform.lib.mock`. Cover:
   - a violating case,
   - a compliant case,
   - an unknown-value case, where it applies.
9. If the rule changes what a fixture reports, update that fixture's `expected.json`. Add it to the catalog above.

## Fixtures

`fixtures/<name>/plan.json` holds a full plan. `expected.json` lists the rule IDs each bundle must report for it. A bundle missing from `expected.json` must report nothing.

| Fixture | Source |
|---|---|
| `aws-compliant` | Generated from `main.tf`, AWS provider v5. Mirrors the app repos. |
| `aws-violations` | Generated from `main.tf`, AWS provider v5. Breaks every AWS rule. |
| `aws-v6-regions` | Generated from `main.tf`, AWS provider v6. Uses per-resource `region`. |
| `azure-compliant` | Written by hand. Mirrors terraform-azure-website-factory. |
| `azure-violations` | Written by hand. Breaks every Azure rule and includes a delete and a replace. |

`make fixtures` regenerates the AWS plans with a real `terraform plan`. The providers use mock credentials and skip every API call, so only `terraform init` needs the network. azurerm cannot plan without real credentials, which is why the Azure plans are hand-written in the same JSON format.
