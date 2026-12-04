# Development

The manifest defines the native conditional settings form. Configuration parsing validates the selected controller, enrollment method and certificate mode before starting a node. Hidden settings from another mode do not affect the active connection.

## State and identity

Node keys, profiles and automatic certificate state use Silo’s encrypted instance store. A SHA-256 namespace of the canonical control-server origin separates coordinators. The state envelope preserves empty values and deletion semantics. Connection intent is retained across restarts.

Sign-in subjects are scoped to their coordinator; private coordinators include scheme and port. The Tailscale subject namespace remains compatible with the upstream provider. Sign-in is available only while the overlay is connected and serving. Closing or renaming the node withdraws its identity before listeners close.

Supplied TLS keys come from encrypted plugin configuration and are never written to local files. Certificates are checked for key matching, validity and server authentication; the assigned MagicDNS hostname is checked before serving, and validity is rechecked at each TLS handshake.

## Dependency adaptation

`make prepare` verifies the pinned Tailscale module checksum before applying the upstream plugin’s small adaptation for external state storage, no local files and no log uploads. It refuses ambiguous or changed patch context. Update the pinned dependency and adaptation together, then rerun the state and ACME integration tests.

## Verification and release

`make check` runs Python packaging checks, Go race tests, the ACME state test, vet and formatting. `scripts/check-headscale.py` adds an end-to-end check against the pinned stable Headscale image with a disposable policy and generated credentials. Other integration tests use local control, DERP and STUN fixtures.

`make dist VERSION=x.y.z` builds and verifies reproducible ZIP archives containing the executable, checksummed manifest and licenses. CI publishes matching raw binaries and checksums. The ATTMonk release workflow tags a tested version and updates the catalog only after the tag’s checks and release assets pass validation.

Keep related feature changes on a topic branch until ready for one release. Import future upstream work as reviewed patches onto this repository’s ATTMonk history.
