#!/usr/bin/env python3
"""Verify the plugin against a disposable stable Headscale control server."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "headscale/headscale:0.29.8@sha256:f549a444481d7ab0ad8b506a7ee43cadb00001a20fbaec34b56f8ccb136735e0"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def main():
    name = "attmonk-headscale-test-" + uuid.uuid4().hex[:12]
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory(prefix="attmonk-headscale-") as temporary:
        directory = Path(temporary)
        directory.chmod(0o755)
        config = {
            "server_url": origin, "listen_addr": "0.0.0.0:8080",
            "metrics_listen_addr": "127.0.0.1:9090", "grpc_listen_addr": "127.0.0.1:50443",
            "unix_socket": "/var/lib/headscale/headscale.sock",
            "noise": {"private_key_path": "/var/lib/headscale/noise.key"},
            "prefixes": {"v4": "100.64.0.0/10", "v6": "fd7a:115c:a1e0::/48"},
            "database": {"type": "sqlite", "sqlite": {"path": "/var/lib/headscale/db.sqlite"}},
            "dns": {"magic_dns": True, "base_domain": "headscale.example.test", "nameservers": {"global": []}, "override_local_dns": False},
            "derp": {"urls": ["https://controlplane.tailscale.com/derpmap/default"]},
            "disable_check_updates": True, "log": {"level": "error"},
            "policy": {"mode": "file", "path": "/etc/headscale/policy.json"},
        }
        policy = {"grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}, {"src": ["*"], "dst": ["*"], "app": {"siloserver.org/cap/silo": [{"role": "user"}]}}]}
        policy_path = directory / "policy.json"
        policy_path.write_text(json.dumps(policy))
        policy_path.chmod(0o644)
        path = directory / "config.json"
        path.write_text(json.dumps(config))
        path.chmod(0o644)
        try:
            run("docker", "run", "--detach", "--name", name, "--user", "1000:1000", "--read-only",
                "--mount", f"type=bind,src={directory},dst=/etc/headscale,readonly",
                "--mount", "type=tmpfs,dst=/var/lib/headscale,tmpfs-mode=1777",
                "--mount", "type=tmpfs,dst=/tmp,tmpfs-mode=1777",
                "--publish", f"127.0.0.1:{port}:8080", IMAGE,
                "--config", "/etc/headscale/config.json", "serve", stdout=subprocess.DEVNULL)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            deadline = time.monotonic() + 60
            while True:
                try:
                    with opener.open(origin + "/health", timeout=1) as response:
                        if response.status == 200:
                            break
                except (OSError, urllib.error.URLError):
                    pass
                if time.monotonic() >= deadline:
                    raise RuntimeError("Headscale fixture did not become healthy")
                time.sleep(0.2)

            def cli(*args):
                result = run("docker", "exec", name, "/ko-app/headscale", "--config", "/etc/headscale/config.json",
                             *args, "--output", "json", stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                return json.loads(result.stdout)

            user = cli("users", "create", "fixture-viewer", "--email", "viewer@example.test")
            key = cli("preauthkeys", "create", "--user", str(user["id"]), "--reusable", "--ephemeral", "--expiration", "1h")["key"]
            if os.environ.get("GITHUB_ACTIONS") == "true":
                print(f"::add-mask::{key}", flush=True)
            environment = {**os.environ, "HEADSCALE_TEST_URL": origin, "HEADSCALE_TEST_AUTH_KEY": key,
                           "GOWORK": "off", "GOMAXPROCS": "4",
                           "GOFLAGS": f'"-modfile={ROOT / ".build/go.mod"}" -mod=readonly -buildvcs=false'}
            run("go", "test", "-race", "-count=1", "-run", "^TestHeadscaleStableControlServer$", "./internal/tailscale", cwd=ROOT, env=environment)
            print("Stable Headscale enrollment, supplied HTTPS, proxying and peer identity passed.")
        finally:
            subprocess.run(["docker", "rm", "--force", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
