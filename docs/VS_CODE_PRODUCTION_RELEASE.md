# Release Agent-ROI from Visual Studio Code

## Publish the Python package

Use Git, Python 3.13, GitHub maintainer access, and an account with project access on PyPI and TestPyPI. Open a clone of the existing [Agent-ROI repository](https://github.com/tarekaelamine-svg/agent-roi) in VS Code. Start from the release branch and keep local credentials and build artifacts out of commits.

### 1. Prepare and review the release branch

- Keep the package, runtime fallback, both Helm version fields, and changelog in sync.
- From the clone, run `.\scripts\prepare_release.ps1`. The **Agent-ROI: Full production validation** task in VS Code runs the same script. It runs tests with the 98% coverage gate, builds both distributions and records their local checksums.
- Open a PR and wait for CI. Verify Python 3.10–3.13, CodeQL, the integration job with PostgreSQL, MCP, LangGraph and the OpenAI Agents SDK, and clean installs from wheel and sdist.
- Merge and record the precise Git commit you intend to tag. Check that the release version is available on both indexes and the tag is available on GitHub.

### 2. Confirm publishing settings before tagging

Set Trusted Publishing on both indexes for GitHub owner `tarekaelamine-svg`, repository `agent-roi`, and workflow `release.yml`. Use the `testpypi` environment on TestPyPI and `pypi` on PyPI. The previous TestPyPI publisher for `testpypi.yml` needs a new mapping. [Trusted Publisher setup](https://docs.pypi.org/trusted-publishers/adding-a-publisher/)

In GitHub **Settings → Environments**, require a reviewer for `pypi` and restrict deployment to release tags. Confirm a reviewer can approve the release under the configured self-review rules. Protect release tags and keep `main` protected. Use a separate `production` environment with its own review rules for the container workflow. [GitHub environment protection](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)

### 3. Tag the reviewed commit

Run the following on the intended version after the workflow and environment settings are in place. Stop if any command fails. Use `git tag -s` if signed tags are required.

```powershell
$version = '2.1.0'
$releaseSha = 'PASTE_REVIEWED_MERGE_SHA'
git fetch origin
git show --no-patch $releaseSha
git merge-base --is-ancestor $releaseSha origin/main
git tag -a "v$version" $releaseSha -m "Agent-ROI $version"
git push origin "refs/tags/v$version"
```

The Python workflow reruns validation on the tag, builds and hashes the two distributions, uploads them to TestPyPI, then verifies their hashes and clean installs in `verify-testpypi`. Confirm that job passed and that the run SHA matches your reviewed commit. Approve the `pypi` job in GitHub Actions. The job checks the hashes again and publishes the original distributions.

### 4. Verify public availability

The workflow downloads both public distributions, checks their hashes and smoke-tests the wheel before creating the GitHub release. Compare the PyPI hashes and provenance to the tagged run and GitHub release checksum file. Confirm from a new environment that the pinned version installs and the readiness entry point is discoverable.

```powershell
py -3.13 -m venv .pypi-venv
.\.pypi-venv\Scripts\python.exe -m pip install "agent-roi==$version"
.\.pypi-venv\Scripts\python.exe -m pip check
.\.pypi-venv\Scripts\agent-roi.exe readiness describe
.\.pypi-venv\Scripts\python.exe -m agent_roi
```

If staging fails, fix the candidate and rerun validation. After an index has accepted a distribution filename, changed bytes need a new version. If an upload partially succeeds, retry missing files only after checking that the published hashes match the approved artifacts. [PyPI publishing troubleshooting](https://docs.pypi.org/publishing/troubleshooting/)

## Publish a container and deploy the control plane

When shipping the optional container, dispatch the GHCR workflow separately on the verified version tag. Confirm the protected `production` environment.

```powershell
gh workflow run container.yml --ref "v$version"
gh run list --workflow container.yml --limit 5
```

### Obtain the immutable container digest

In GitHub, open **Packages > agent-roi**, or run:

```powershell
docker buildx imagetools inspect ghcr.io/tarekaelamine-svg/agent-roi:$version
```

Copy the `sha256:...` manifest digest. Never deploy the mutable tag alone.

Copy the production values template:

```powershell
Copy-Item deployment\helm\agent-roi\values-production.example.yaml values-production.yaml
```

Edit `values-production.yaml` and set:

- The actual GHCR repository.
- The immutable image digest.
- OIDC issuer, audience, and JWKS URL.
- The selected signing provider and KMS/Vault key identifier.
- Network-policy egress rules.
- Internal ingress host and TLS secret.
- Workload-identity service-account annotations.

Do not commit `values-production.yaml` if it contains environment-specific sensitive configuration.

### Provision infrastructure

Use one cloud-specific directory under `deployment/terraform/` as a reference. Create a separate environment directory rather than applying directly from the reference module.

Example:

```powershell
Set-Location deployment\terraform\aws
terraform init
terraform plan -out agent-roi-prod.tfplan
terraform apply agent-roi-prod.tfplan
```

Before applying, have a cloud/platform reviewer confirm:

- Private network routing.
- PostgreSQL high availability, backups, point-in-time recovery, and deletion protection.
- Workload-identity permissions.
- KMS/HSM signing permissions.
- Secret-manager integration.
- Logging and alerting.

### Create production Kubernetes secrets

Use External Secrets, Secrets Store CSI, or your cloud’s workload identity when available. The following direct commands are examples, not the preferred long-term secret-management method:

```powershell
kubectl create namespace agent-roi
kubectl -n agent-roi create secret generic agent-roi-database `
  --from-literal=dsn='postgresql://RUNTIME_USER:PASSWORD@HOST:5432/agentroi?sslmode=require'
kubectl -n agent-roi create secret generic agent-roi-outbox `
  --from-file=destinations.json='.\destinations.production.json'
```

For HMAC only:

```powershell
kubectl -n agent-roi create secret generic agent-roi-signing `
  --from-literal=secret='base64:REPLACE_WITH_RANDOM_VALUE'
```

KMS-backed configurations should use workload identity and do not require the HMAC secret.

### Run migrations with a dedicated role

Use a migration DSN that has DDL privileges:

```powershell
$env:AGENT_ROI_POSTGRES_DSN = 'postgresql://MIGRATION_USER:PASSWORD@HOST:5432/agentroi?sslmode=require'
.\.pypi-venv\Scripts\agent-roi-db.exe status --schema agent_roi
.\.pypi-venv\Scripts\agent-roi-db.exe migrate --schema agent_roi
.\.pypi-venv\Scripts\agent-roi-db.exe status --schema agent_roi
```

Take and verify a database backup before migration. The application runtime account should not retain schema-creation privileges.

The Helm chart also includes a pre-install/pre-upgrade migration job. Use one migration mechanism per release and make the ownership explicit in your runbook.

### Deploy to staging

Validate the chart locally:

```powershell
helm lint deployment\helm\agent-roi
helm template agent-roi deployment\helm\agent-roi `
  --namespace agent-roi-staging `
  --values values-staging.yaml > rendered-staging.yaml
```

Deploy:

```powershell
helm upgrade --install agent-roi deployment\helm\agent-roi `
  --namespace agent-roi-staging `
  --create-namespace `
  --values values-staging.yaml `
  --atomic `
  --wait `
  --timeout 15m
```

Run staging tests for authentication, cross-tenant denial, policy publication and rollback, approval separation of duties, ROI evidence deduplication, audit-chain verification, outbox retries, dead-letter handling, database failover, and KMS signing.

### Deploy a production canary

Use the same image digest tested in staging. Start with a restricted internal cohort and conservative approval policies:

```powershell
helm upgrade --install agent-roi deployment\helm\agent-roi `
  --namespace agent-roi `
  --create-namespace `
  --values values-production.yaml `
  --atomic `
  --wait `
  --timeout 15m
```

Monitor:

- API and policy-resolution latency.
- Authentication and authorization failures.
- PostgreSQL connections and transaction latency.
- Audit-chain verification failures.
- Outbox lag, retries, and dead letters.
- Approval latency.
- Agent cost and realized-value metrics.

Expand from one low-risk agent to additional agents only after the agreed observation period passes.

### Rollback

Application rollback:

```powershell
helm history agent-roi -n agent-roi
helm rollback agent-roi PREVIOUS_REVISION -n agent-roi --wait
```

Policy rollback should use the control-plane policy rollback operation independently of Helm.

If the PyPI release is defective, yank the affected version with a reason, then publish the correction under a new version.

### Final production approval checklist

Production approval requires evidence that:

- All GitHub checks pass on the tagged commit.
- TestPyPI and PyPI clean-environment installs pass.
- The container digest, SBOM, and provenance attestation are recorded.
- Real PostgreSQL integration, backup, restore, and failover tests pass.
- Actual OIDC and workload identity tests pass.
- KMS/HSM signing and rotation tests pass.
- Network policy, TLS, ingress, and egress controls are approved.
- Outbox outage and recovery testing passes.
- Dashboards and alerts are active.
- Staging rollback has been rehearsed.
- The production change record has approvals and a rollback owner.
