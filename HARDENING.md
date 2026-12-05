# Hardening patch 1: credential storage isolation

Base: upstream v1.9.4 (`a0432cceb4c02586a67fdce14ecf134247ecdb09`).

## Scope

- Move the Playactor Remote Play registration store from
  `/config/ps5-mqtt/credentials.json` to `/data/credentials.json`.
- Set `umask 077` in the shared Home Assistant startup script so newly
  created files and directories use restrictive default permissions.
  This does not change the permissions of existing files.
- Remove the `config:rw` mount from both stable and edge add-on
  manifests because they use the same startup script.

Home Assistant provides persistent add-on-specific storage at `/data`.
The application configuration remains at `/data/options.json`.
The Remote Play registration store is distinct from the optional PSN
presence/authentication store (`psn-auth.json`). Local discovery can be
used without pairing, but wake and standby require console registration.
For local-only operation, leave `psn_accounts: []`; the normal pairing
flow may still require a one-time Sony login.

## Migration and rollback

This fork targets a fresh installation. There is intentionally no automatic
migration and no temporary access to the Home Assistant configuration.
Existing installations of the original add-on must pair again or arrange a
secure, explicit migration of their registration data. Do not copy
credentials to the repository or logs. Rollback of a source-only change is
a revert of this commit; keep registration files private when switching
between builds.

## Build and verification

This is a source-only patch, not an installable hardened release.
Both manifests still refer to the upstream image. Do not install from
this branch as-is: build an image containing the patched shared startup
script and point the intended manifest at that image before deployment.

Before deployment, verify:

1. Shell syntax and add-on manifest validity.
2. The built image uses the new path and restrictive umask.
3. Start without the `/config` mount; check MQTT connection and discovery.
4. Pair a test console, check credential file ownership and mode (expected
   no group/other access on a newly created file), and verify persistence
   across app restarts.
5. Verify status polling and explicitly authorized wake/standby tests.
6. Confirm the app works with no PSN presence accounts configured.

## Remaining risks

This patch does not change host networking, MQTT authorization,
web authentication, logging, runtime user privileges, or dependency
and image provenance. It does not establish that all dependencies are
safe. Review those separately before production use.

## Hardening patch 2: non-publishing test build

The new `.github/workflows/hardening-test.yml` workflow targets only
`oberthuer/ps5-mqtt` on `hardening/v1.9.4`. Its token has read-only
contents permission, checkout does not persist credentials, and the two
external GitHub Actions are pinned by commit SHA. No registry login,
package write permission, image push, image artifact upload, signing,
release, or Home Assistant access is included.

A new workflow on a non-default branch may not be dispatchable through
the Actions UI. As an explicit alternative, push a commit whose message
contains `[hardening-test]` on this branch to start the build (after
enabling Actions on the fork). A normal push can create a skipped run
but does not run the build job. Do not open a same-repository PR solely
to trigger tests: the inherited CI may publish a standalone PR image.

The regression test (`bash scripts/test-hardening.sh`) parses both
manifests and exercises the real startup script with synthetic Bashio
and node stubs, checking the effective umask and file/directory modes.
It never connects to MQTT or a console. The workflow also runs upstream
checks and builds both native Linux architectures (amd64 and arm64).
It reuses the upstream packaging step and Dockerfile, resolves the base
image tag to a digest at build time, and exports an ephemeral OCI
archive with BuildKit provenance and an SPDX SBOM. The archive checker
verifies the embedded startup script, source/revision labels and
attestation linkage to the platform image digest. Digests and the local
archive checksum are recorded in the workflow log/summary; the archive
and attestations are not uploaded or published.

### Image identity and provenance

- Local test tag: `local/ps5-mqtt-hardened:1.9.4-test-<full-commit-sha>`.
- Proposed future registry repository:
  `ghcr.io/oberthuer/ps5-mqtt-hardened`.
- Proposed future release version: `1.9.4-hardened.1` (distinct from
  upstream); use the exact same version in the Home Assistant manifest
  and registry tag, and a distinct add-on slug. Confirm version handling
  with Supervisor before release.
- The current manifests intentionally still refer to the upstream image.
  Neither the proposed registry repository nor release version exists
  as a deployment artifact as part of this patch.
- BuildKit attestations in the local archive are unsigned evidence, not
  independent verification of builder identity. Future publication should
  use immutable image digests, verify the expected source revision and
  builder workflow, and sign/verify the published multi-arch digest.

This test build is not fully reproducible: upstream still installs a
global unpinned Playactor package, uses runtime npm install, and resolves
OS packages, BuildKit and its SBOM generator at build time. The base
digest is resolved per run, not pinned in source. Review and pin these
inputs, scan the image/SBOM, and assess logs, MQTT ACLs and web exposure
before production. No functional PS5 test is part of this workflow.

## Hardening patch 3a: security evidence baseline

This diagnostic build intentionally leaves the Dockerfile and runtime
dependency resolution unchanged. Findings describe this new build, not
necessarily the historical build #3. The OCI checker additionally
validates each selected platform blob and exports the unsigned in-toto
SBOM/provenance statements, SPDX predicate and image identity. A private
OCI layout contains just the verified platform image.

The diagnostic script imports that layout into the runner's local
Docker daemon via Skopeo, checks the config digest and architecture,
and runs only npm with a read-only filesystem, no extra capabilities,
no host mounts and a temporary cache. Inventory runs without network;
the audit alone uses the runner network to contact the public npm
registry. Global dependencies are inventoried separately; npm audit
does not cover the global install. Trivy scans the exact verified OCI
manifest, including OS and application dependencies. Trivy 0.77.0
release archives are pinned by SHA256 per architecture; scanner DB
updates and runner/Skopeo versions are still dynamic. Findings are
diagnostic, not release gates; invalid scan/audit output fails the job.

Only explicitly listed JSON/text evidence and its checksums are
uploaded for 90 days. No OCI archives, layer blobs, Docker images or
credentials are uploaded. BuildKit minimal provenance is unsigned;
the public repository build uses no real MQTT or PSN secrets. Do not
add secrets to these diagnostics. The evidence upload may be partial
on failure; check job status and diagnostic status before interpreting
a missing report as a clean scan. Runtime pinning and remediation are
separate patches; no deployment is authorized by a successful build.

## Hardening patch 3a.1: independent diagnostics

Run #4 built and verified both OCI images, but Skopeo could not
convert zstd-compressed layers for the local Docker daemon. Force gzip
compression on all exported OCI image layers, including inherited
layers, without changing application or runtime package definitions.

Run NPM SCA and Trivy in separate workflow steps. Each requires a
successful OCI verification but does not depend on the other diagnostic
step succeeding. The Trivy step reads the verified OCI layout directly;
it does not import an image into Docker. Diagnostic failures still fail
the job. Record both step outcomes and retain available allowlisted
reports and checksums even if a diagnostic step fails. A missing report
is not a clean scan. Runtime resolution remains dynamic, so the new
baseline need not match run #4 byte for byte.

## Hardening patch 3b.1: supported Home Assistant base

Switch the shared add-on Dockerfile, build manifest and diagnostic
workflow to the official multi-architecture Home Assistant base
`ghcr.io/home-assistant/base:3.24`. BuildKit selects the requested
Linux platform (amd64 or arm64). The diagnostic workflow resolves
the multi-arch index digest before building and records it as evidence;
the tag is not yet permanently pinned in source.

The JavaScript package manifests, workspace lockfile, NPM installation
commands and application code are intentionally unchanged. The Node.js
minimum version constraint is unchanged as well; the actual Node.js,
npm, OS package and helper binary versions may change with the base.
Dynamic NPM resolution can also introduce unrelated package changes.
Compare the new SBOM, audit and Trivy reports against run #5 before
attributing any observed change to the base alone.

The target is a locally operated Home Assistant application, not an
internet-facing service. Assess residual findings in that context,
including local-network access and credential protection. A successful
diagnostic build is not a deployment authorization or proof of
runtime reachability. No image publication, release, or installation
is included. The standalone Dockerfile is outside this HA-specific
patch and remains unchanged.
