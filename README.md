# Tailscale & Headscale for Silo

Private HTTPS access to Silo through Tailscale or an existing Headscale control server. Uses Silo’s settings forms, encrypted configuration and network-access controls.

## Configure

Install **Tailscale & Headscale** from the ATTMonk catalog. Disable the community Tailscale plugin before enabling this one: Silo runs one enabled provider for the `tailscale` network at a time. This plugin has a separate identity and requires its own enrollment.

1. Choose **Control server type**:
   - **Tailscale** uses the standard service. Enable MagicDNS and HTTPS certificates in Tailscale.
   - **Headscale** reveals a required **Headscale server URL**, such as `https://headscale.example.com`. The URL must be an origin without credentials or a path. HTTP is accepted only on loopback addresses.
2. Choose **Enrollment method**:
   - **Approve in browser**: connect, then open the authorization link for each host.
   - **Auth key**: enter a Tailscale auth key or Headscale pre-auth key. Use a reusable key when enrolling proxy nodes.
3. For Headscale, choose **Silo HTTPS certificates**:
   - **Supply certificate and key** works with stable Headscale. Paste the certificate chain, leaf first, and its matching unencrypted PEM private key. The certificate must cover each node’s assigned MagicDNS hostname; a wildcard can cover the server and its proxies. Use a chain trusted by viewing devices. Replace supplied certificates before they expire.
   - **Automatic from Headscale** requires a control server configured to issue node certificates. Stable Headscale 0.29.8 does not provide that path; use supplied certificates with it.
4. Save configuration, then connect under **Network Access**. Use the reported HTTPS address from devices joined to the same network.

The supplied certificate is for Silo’s private-network addresses, separate from the Headscale control server’s own HTTPS certificate. The API host and every proxy must trust the control server’s certificate through their normal system CA configuration.

Keep the hostname `silo` for name-based discovery. Tags and access policy are managed by the selected control server. Discovery optionally opens port 80 for a redirect to the node’s HTTPS address; it never proxies plaintext requests to Silo.

## Network sign-in

Enable network sign-in in Silo’s Sign-in settings. **Who can sign in** and **Subnet routers** control eligibility. A `siloserver.org/cap/silo` app grant can set a user or admin role on either control server. See the [Silo sign-in guide](https://siloserver.org/docs/tailscale-sign-in) for policy examples and shared-device behavior.

Changing control servers selects a separate encrypted node-state store and sign-in namespace. Switching back reuses that coordinator’s saved identity. Changing an enrollment key does not replace an already-enrolled node.

## Build and verify

Requires Go 1.27.4+, Python 3 and Docker for the stable Headscale fixture.

```sh
make check
python3 scripts/check-headscale.py
make audit
make dist
```

The fixture creates disposable users and credentials and removes its container afterwards. It verifies stable Headscale enrollment, HTTPS, proxying and policy-granted peer sign-in without using a production tailnet.

Release archives and raw binaries are built for Linux amd64/arm64 and macOS arm64. [Development notes](docs/DEVELOPMENT.md).

## Upstream

Derived from [Silo Community’s Tailscale plugin](https://github.com/Silo-Community/silo-plugin-tailscale/tree/e6a936ccdc21bedf1de6e56f2f13a28c7e9d9359), imported from that source snapshot. Upstream copyright and the [MIT license](LICENSE) are preserved. Tailscale dependency licenses are included in release archives.
