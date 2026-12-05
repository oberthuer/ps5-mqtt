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
