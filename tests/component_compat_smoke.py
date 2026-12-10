#!/usr/bin/env python3
"""Real historical agent and old/new servers. Temporary data; no installation."""
import json, os, platform, signal, socket, sqlite3, struct, subprocess, sys
import tempfile, time, urllib.request
from pathlib import Path

old_server, old_agent, new_server, new_agent = [Path(p).resolve() for p in sys.argv[1:]]
assert os.geteuid() != 0, "compatibility test must not run as root"
def version(binary):
    return subprocess.check_output([binary, "--version"], text=True).strip()
assert version(old_server) == version(old_agent) == "0.8.15"
server_version, agent_version = version(new_server), version(new_agent)
assert agent_version == Path("AGENT_VERSION").read_text().strip()
assert server_version != "0.8.15"
os_id = "macos" if platform.system() == "Darwin" else "linux"
arch = {"arm64":"aarch64","aarch64":"aarch64","x86_64":"x86_64"}[platform.machine()]
admin = "a" * 64
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
base = f"http://127.0.0.1:{port}"
ap = "/api/v1/admin"
def call(path, body=None, token=admin):
    req = urllib.request.Request(base + path,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization":"Bearer "+token, "Content-Type":"application/json"})
    with urllib.request.urlopen(req, timeout=15) as result:
        return json.loads(result.read())

def wait_for(fn, timeout, label):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            value = fn()
            if value:
                return value
        except (OSError, sqlite3.OperationalError):
            pass
        time.sleep(1)
    raise AssertionError("timeout: " + label)

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    root.chmod(0o700)
    db = root / "test.db"
    keys, releases = root / "keys", root / "agent-releases"
    subprocess.run([old_server, "release-keygen", keys], check=True)
    # A non-executed identity fixture for an existing trusted manifest.
    b = bytearray(64)
    if os_id == "linux":
        b[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", b, 16, 3, 62 if arch == "x86_64" else 183)
    else:
        struct.pack_into("<IIII", b, 0, 0xfeedfacf,
                         0x01000007 if arch == "x86_64" else 0x0100000c, 0, 2)
    b += b"\0ISEC-AGENT-IDENTITY-V1:0.8.15\0"
    fixture = root / "fixture"
    fixture.write_bytes(b)
    manifest = json.loads(subprocess.check_output([old_server, "sign-agent-target",
        keys/"private.pkcs8", fixture, "0.8.15", os_id, arch, releases]))
    (releases/"agent-release.pub").write_bytes((keys/"agent-release.pub").read_bytes())
    original_releases = {str(p.relative_to(releases)):p.read_bytes()
                         for p in releases.rglob("*") if p.is_file()}
    env = dict(os.environ, ISEC_ADMIN_TOKEN=admin, ISEC_DB=str(db),
        ISEC_LISTEN=f"127.0.0.1:{port}", ISEC_VULN_SYNC="0",
        ISEC_RISK_SYNC="0", ISEC_APPLE_SYNC="0")
    procs = []
    def launch(binary, name, *args):
        with (root/(name+".log")).open("w") as out:
            p = subprocess.Popen([binary, *args], env=env, stdout=out,
                                 stderr=subprocess.STDOUT, start_new_session=True)
        procs.append(p)
        return p
    def stop(p):
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGTERM)
            try:
                p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait(timeout=15)
    def start_server(binary, name):
        p = launch(binary, name)
        expected = version(binary)
        wait_for(lambda: call("/healthz") == {"status":"ok","protocol":1,"version":expected},
                 90, name)
        return p
    def enroll(binary, name):
        cfgdir = root/name
        cfgdir.mkdir(mode=0o700)
        key = call(ap+"/enrollment-keys", {"label":name,"ttl_minutes":30,
                    "max_uses":1,"auto_approve":True})["key"]
        kfile = cfgdir/"key"
        kfile.write_text(key)
        kfile.chmod(0o600)
        cfg = cfgdir/"agent.json"
        subprocess.run([binary, "enroll", "--server", base, "--allow-local-http",
                        "--config", cfg, "--key-file", kfile, "--defer-inventory"],
                       check=True, timeout=90, env=env)
        kfile.unlink(missing_ok=True)
        data = json.loads(cfg.read_text())
        data["interval_seconds"] = 15
        data["inventory_interval_seconds"] = 3600
        data["macos_app_store_catalog"] = False
        cfg.write_text(json.dumps(data))
        cfg.chmod(0o600)
        return cfg, data
    def snapshot(device, expected_version, after=-1):
        info = call(ap+"/devices/"+device)
        d, inv = info["device"], info["inventory"]
        if inv and d["inventory_revision"] > after:
            assert inv["protocol"] == 1 and inv["agent_version"] == expected_version
            assert inv["platform"] == os_id and inv["arch"] == arch
            return d
    def assert_no_upgrade(device, token, observed_version):
        path = "/api/v1/agent/"+device
        assert call(path+"/releases/managed-poll", {"version":observed_version,
            "arch":arch,"public_key":manifest["public_key"],"supervisor":"configured"},
            token) is None
        info = call(ap+"/devices/"+device)
        assert info["agent_releases"] == []
        assert not info["release_catalog"]["eligible"]
        assert info["release_catalog"]["reason"] == "already_current"
    try:
        s = start_server(old_server, "old-server")
        cfg, data = enroll(old_agent, "old-agent")
        device, token = data["device_id"], data["token"]
        cfg_bytes = cfg.read_bytes()
        agent = launch(old_agent, "old-agent-before", "run", "--config", cfg)
        d = wait_for(lambda: snapshot(device, "0.8.15"), 600, "old agent inventory")
        assert_no_upgrade(device, token, "0.8.15")
        revision = d["inventory_revision"]
        stop(agent)
        stop(s)
        s = start_server(new_server, "new-server")
        assert call("/api/v1/agent/"+device+"/status", token=token)["approval"] == "approved"
        persisted = call(ap+"/devices/"+device)
        assert persisted["device"]["id"] == device and persisted["device"]["inventory_revision"] >= revision
        revision = persisted["device"]["inventory_revision"]
        assert cfg.read_bytes() == cfg_bytes
        assert_no_upgrade(device, token, "0.8.15")
        job = call(ap+"/devices/"+device+"/jobs", {"kind":"scan"})["id"]
        agent = launch(old_agent, "old-agent-after", "run", "--config", cfg)
        wait_for(lambda: snapshot(device, "0.8.15", revision), 600, "inventory after upgrade")
        def result():
            with sqlite3.connect(db, timeout=10) as conn:
                row = conn.execute("SELECT status,message,exit_code FROM jobs WHERE id=?", (job,)).fetchone()
            if row and row[0] in ("failed", "expired", "cancelled", "manual_review"):
                raise AssertionError("old agent scan did not succeed: " + repr(row))
            # Wire outcome is 'scanned'; the persistent successful status is
            # 'succeeded' for both scan and native update results.
            if row and row[0] == "succeeded":
                assert row[1] == "Inventory received by server" and row[2] is None, row
                return True
            return False
        wait_for(result, 660, "old agent scan report")
        assert_no_upgrade(device, token, "0.8.15")
        stop(agent)
        new_cfg, new_data = enroll(new_agent, "new-agent")
        new_device = new_data["device_id"]
        assert new_device != device
        new_proc = launch(new_agent, "new-agent-run", "run", "--config", new_cfg)
        wait_for(lambda: snapshot(new_device, agent_version), 600, "new agent inventory")
        assert_no_upgrade(new_device, new_data["token"], agent_version)
        stop(new_proc)
        assert len(call(ap+"/devices")["devices"]) == 2
        assert {str(p.relative_to(releases)):p.read_bytes()
                for p in releases.rglob("*") if p.is_file()} == original_releases
        assert cfg.read_bytes() == cfg_bytes
        print(f"PASS: {os_id}/{arch}, actual 0.8.15 agent with {server_version} server; "
              f"mixed {agent_version} agent, preserved UUID/token, scan report and signed release bytes")
    finally:
        for p in reversed(procs):
            stop(p)
        for log in root.glob("*.log"):
            print(log.name, log.read_text(errors="replace")[-2000:])
