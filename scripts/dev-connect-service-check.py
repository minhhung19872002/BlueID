"""Real check of `blueid-connect install` under systemd (docs/00 D50).

Publishes Connect for linux-x64, starts a container whose PID 1 is systemd, then inside it: keygen, install, start, and checks
that the unit is active (Type=notify reached READY), runs as its own system user inside the sandbox, keeps its key 0600 and its
state folder 0700, logs to the journal, stops cleanly and uninstalls. The agent points at an unreachable LDAP server: each sync
fails and is logged, the process stays up (BUG-112). Usage: python scripts/dev-connect-service-check.py
"""
import io
import json
import pathlib
import subprocess
import sys
import time
import uuid

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / ".cache" / "connect-service-check"
IMAGE = "blueid-connect-systemd-check"
NAME = "blueid-connect-systemd-check"
results = []


def run(*args, check=True, capture=True):
    p = subprocess.run(args, capture_output=capture, text=True, encoding="utf-8", errors="replace")
    if check and p.returncode != 0:
        raise SystemExit(f"FAILED {' '.join(args)}\n{p.stdout}\n{p.stderr}")
    return p


def sh(command, check=True):
    return run("docker", "exec", NAME, "sh", "-c", command, check=check)


def expect(label, ok, detail=""):
    results.append((label, ok))
    print(("PASS " if ok else "FAIL ") + label + (f"  ({detail})" if detail else ""))


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    publish = OUT / "publish"
    run("dotnet", "publish", str(ROOT / "src" / "BlueID.Connect"), "-c", "Release", "-r", "linux-x64", "--self-contained", "false",
        "-o", str(publish), capture=True)
    (OUT / "Dockerfile").write_text(
        "FROM mcr.microsoft.com/dotnet/runtime:10.0\n"
        "RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv procps && rm -rf /var/lib/apt/lists/*\n"
        "COPY publish /opt/blueid-connect\n"
        "STOPSIGNAL SIGRTMIN+3\n"
        'CMD ["/lib/systemd/systemd"]\n', newline="\n")
    run("docker", "build", "-q", "-t", IMAGE, str(OUT))
    run("docker", "rm", "-f", NAME, check=False)
    run("docker", "run", "-d", "--name", NAME, "--privileged", "--cgroupns=host", "-v", "/sys/fs/cgroup:/sys/fs/cgroup:rw",
        "--tmpfs", "/run", "--tmpfs", "/run/lock", IMAGE)
    try:
        for _ in range(30):
            if sh("systemctl is-system-running", check=False).stdout.strip() in ("running", "degraded"):
                break
            time.sleep(1)
        settings = {
            "BlueId": {"Issuer": "https://id.unreachable.invalid", "TenantId": str(uuid.uuid4()), "ClientId": str(uuid.uuid4()), "KeyFile": "agent.pem"},
            "Ldap": {"Host": "127.0.0.1", "Port": 1, "BindDn": "cn=x", "UserBase": "dc=x", "GroupBase": "dc=x"},
            "Sync": {"IntervalSeconds": 5},
        }
        sh("cat > /opt/blueid-connect/appsettings.json <<'EOF'\n" + json.dumps(settings) + "\nEOF")
        sh("cd /opt/blueid-connect && ./blueid-connect keygen agent.pem > /dev/null")
        install = sh("/opt/blueid-connect/blueid-connect install", check=False)
        expect("install succeeds", install.returncode == 0, install.stdout.strip().splitlines()[0] if install.stdout else install.stderr)
        analyze = sh("systemd-analyze verify /etc/systemd/system/blueid-connect.service 2>&1", check=False)
        expect("systemd-analyze verify: no complaints", analyze.returncode == 0 and analyze.stdout.strip() == "", analyze.stdout.strip())
        expect("unit enabled", sh("systemctl is-enabled blueid-connect", check=False).stdout.strip() == "enabled")
        sh("systemctl start blueid-connect")
        time.sleep(8)
        expect("unit active (READY notified)", sh("systemctl is-active blueid-connect", check=False).stdout.strip() == "active")
        pid = sh("systemctl show -p MainPID --value blueid-connect").stdout.strip()
        user = sh(f"ps -o user= -p {pid}", check=False).stdout.strip()
        expect("runs as its own system user", user == "blueid-connect", user)
        expect("no capabilities", sh(f"grep CapEff /proc/{pid}/status").stdout.split()[-1] == "0000000000000000")
        expect("no new privileges", sh(f"grep NoNewPrivs /proc/{pid}/status").stdout.split()[-1] == "1")
        key = sh("stat -c '%U %a' /opt/blueid-connect/agent.pem").stdout.strip()
        expect("key owned by the service user, 0600", key == "blueid-connect 600", key)
        state = sh("stat -c '%U %a' /var/lib/blueid-connect").stdout.strip()
        expect("state folder 0700", state == "blueid-connect 700", state)
        settings_mode = sh("stat -c '%G %a' /opt/blueid-connect/appsettings.json").stdout.strip()
        expect("settings readable by the service group only", settings_mode == "blueid-connect 640", settings_mode)
        journal = sh("journalctl -u blueid-connect --no-pager -o cat", check=False).stdout
        expect("sync failures logged to the journal, process kept running", "Sync failed" in journal)
        write = sh("su -s /bin/sh blueid-connect -c 'touch /opt/blueid-connect/x' 2>&1", check=False)
        expect("service user cannot write the program folder", write.returncode != 0)
        exposure = sh("systemd-analyze security blueid-connect --no-pager 2>&1 | tail -1", check=False).stdout.strip()
        print("     " + exposure)
        started = time.time()
        sh("systemctl stop blueid-connect")
        expect("stops cleanly within 10 s", time.time() - started < 10 and
               sh("systemctl show -p Result --value blueid-connect").stdout.strip() == "success")
        uninstall = sh("/opt/blueid-connect/blueid-connect uninstall", check=False)
        expect("uninstall removes the unit", uninstall.returncode == 0 and sh("test -e /etc/systemd/system/blueid-connect.service", check=False).returncode != 0)
        missing = sh("cd /tmp && CONNECT_BlueId__KeyFile=missing.pem /opt/blueid-connect/blueid-connect install 2>&1", check=False)
        expect("install with a key the service could not read is refused", missing.returncode != 0 and "not found" in missing.stdout,
               missing.stdout.strip())
    finally:
        run("docker", "rm", "-f", NAME, check=False)
        run("docker", "rmi", IMAGE, check=False)

    failed = [label for label, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} PASS")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
