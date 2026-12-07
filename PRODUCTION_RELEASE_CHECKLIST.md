# Agent-ROI production release checklist

## Repository and package

- [ ] Source is committed to a protected GitHub repository.
- [ ] CI passes on Python 3.10–3.13 and the live integration job passes on the exact release SHA.
- [ ] Combined coverage is at least 98%.
- [ ] Package metadata, runtime fallback, Helm chart and application versions, changelog, and tag agree.
- [ ] One wheel and one source distribution pass `twine check --strict`, clean installation, and `pip check`.
- [ ] The staged wheel and sdist match the build hashes and pass installed-package smoke tests.
- [ ] Trusted Publishing on both indexes points to `release.yml` and the matching environment.
- [ ] The required reviewer approves the `pypi` job after `verify-testpypi` passes.
- [ ] PyPI files match the recorded hashes, and the fresh public install and GitHub release assets are verified.

## Container and supply chain

- [ ] For a container release, manually run the GHCR workflow on the verified version tag.
- [ ] Multi-architecture digest is recorded.
- [ ] SBOM and provenance attestation exist.
- [ ] Image vulnerability scan meets policy.
- [ ] Helm values use the immutable digest.

## Infrastructure

- [ ] PostgreSQL backup, restore, PITR, failover, and capacity tests pass.
- [ ] Migration and runtime database roles are separated.
- [ ] OIDC, RBAC, and workload identity are validated against production providers.
- [ ] KMS/HSM or Vault signing is validated, including key rotation.
- [ ] Kubernetes network policy, ingress TLS, egress controls, and secrets delivery are approved.
- [ ] Outbox outage, retry, replay, and dead-letter tests pass.

## Rollout

- [ ] Staging uses the production image digest.
- [ ] Staging smoke and adversarial tests pass.
- [ ] Rollback is rehearsed.
- [ ] Production change record has approvers, owner, monitoring window, and rollback owner.
- [ ] Canary cohort and success thresholds are defined.
