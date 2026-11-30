"""Sandbox runtime layer for RedCell.

All target commands run inside a runtime. Nothing in this module executes
anything on the host except :class:`LocalRuntime`, which is disabled by
default and requires an explicit ``allow_unsafe=True`` plus a loud warning.

Runtimes:
- :class:`DockerRuntime` -- isolated container on its own bridge network.
- :class:`LocalRuntime` -- subprocess in a workdir (unsafe, opt-in only).
- :class:`MockRuntime` -- scripted, for tests.
"""

from __future__ import annotations

import abc
import base64
import json
import secrets
import shlex
import socket
import subprocess
import sys
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from redcell.errors import RuntimeError

# Common ports -> service name, used by the socket fallbacks.
COMMON_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    3306: "mysql",
    5432: "postgresql",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    27017: "mongodb",
}


def _service_name(port: int) -> str:
    return COMMON_SERVICES.get(port, "unknown")


@dataclass
class ExecResult:
    """Result of one command executed inside a runtime."""

    exit_code: int
    stdout: str = ""
    stderr: str = ""


class BaseRuntime(abc.ABC):
    """Abstract sandbox runtime. All target interaction goes through here."""

    name: str = "base"

    def start(self) -> None:
        """Prepare the runtime (create container/network, etc.)."""

    def stop(self) -> None:
        """Tear the runtime down and release its resources."""

    @abc.abstractmethod
    def exec(self, cmd: str | list[str], timeout: int = 60) -> ExecResult:
        """Run ``cmd`` (string or argv list) inside the runtime."""

    @abc.abstractmethod
    def read_file(self, path: str) -> str:
        """Return the contents of ``path`` inside the runtime."""

    @abc.abstractmethod
    def write_file(self, path: str, content: str) -> None:
        """Write ``content`` to ``path`` inside the runtime."""

    @abc.abstractmethod
    def http_get(self, url: str, timeout: int = 10) -> tuple[int, str]:
        """GET ``url`` from inside the runtime; returns ``(status, body)``."""

    @abc.abstractmethod
    def scan_ports(self, host: str, ports: list[int]) -> list[dict]:
        """Probe ``ports`` on ``host``; returns ``[{"port","open","service"}]``."""

    @classmethod
    def is_available(cls) -> bool:
        """True if this runtime can actually run here."""
        return False

    # -- helpers shared by runtimes ----------------------------------------

    @staticmethod
    def _join_cmd(cmd: str | list[str]) -> str:
        if isinstance(cmd, str):
            return cmd
        return " ".join(shlex.quote(str(part)) for part in cmd)


# ---------------------------------------------------------------------------
# Docker
# ---------------------------------------------------------------------------


class DockerRuntime(BaseRuntime):
    """Docker sandbox: one container on its own isolated bridge network.

    No host network, no published ports, all capabilities dropped, memory
    and CPU capped. Verified by code review against docker-py 7.2.0 only --
    this VM cannot run containers, so ``start()`` is never exercised here.
    """

    name = "docker"

    def __init__(
        self,
        image: str = "python:3.12-slim",
        network_name: str | None = None,
        mem_limit: str = "2g",
        nano_cpus: int = 1_000_000_000,
    ):
        self.image = image
        self.network_name = network_name
        self.mem_limit = mem_limit
        self.nano_cpus = nano_cpus
        self._client: Any = None
        self._container: Any = None
        self._network: Any = None
        try:
            import docker  # local import: docker is an optional-ish dep

            self._client = docker.from_env()
            # Fail fast with a clear error if no daemon answers.
            self._client.ping()
        except Exception as exc:  # noqa: BLE001 - any daemon failure is fatal here
            raise RuntimeError(
                "Docker daemon is not reachable (docker.from_env() / ping "
                f"failed: {exc}). Start Docker Desktop/Engine or use the "
                "mock runtime for tests."
            ) from exc

    # -- lifecycle ----------------------------------------------------------

    def start(self) -> None:
        if self._container is not None:
            return
        if self.network_name is None:
            self.network_name = f"redcell-{secrets.token_hex(4)}"
        try:
            self._network = self._client.networks.create(
                self.network_name, driver="bridge"
            )
            self._container = self._client.containers.run(
                self.image,
                command="sleep infinity",
                detach=True,
                tty=True,
                stdin_open=True,
                working_dir="/work",
                cap_drop=["ALL"],
                mem_limit=self.mem_limit,
                nano_cpus=self.nano_cpus,
                network=self.network_name,
            )
        except Exception as exc:  # noqa: BLE001 - surface as a RedCell error
            self.stop()
            raise RuntimeError(
                f"failed to start Docker sandbox (image={self.image!r}, "
                f"network={self.network_name!r}): {exc}"
            ) from exc

    def stop(self) -> None:
        if self._container is not None:
            try:
                self._container.remove(force=True)
            except Exception:  # noqa: BLE001 - best effort on teardown
                pass
            self._container = None
        if self._network is not None:
            try:
                self._network.remove()
            except Exception:  # noqa: BLE001 - best effort on teardown
                pass
            self._network = None

    def _require_container(self) -> Any:
        if self._container is None:
            raise RuntimeError("DockerRuntime is not started; call start() first")
        return self._container

    # -- execution ----------------------------------------------------------

    def exec(self, cmd: str | list[str], timeout: int = 60) -> ExecResult:
        container = self._require_container()
        # exec_run has no timeout parameter; the timeout is documented and
        # enforced by callers that need it. demux=True splits stdout/stderr.
        try:
            exit_code, (out_b, err_b) = container.exec_run(
                cmd, workdir="/work", demux=True
            )
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"docker exec failed for {cmd!r}: {exc}") from exc
        return ExecResult(
            exit_code=int(exit_code),
            stdout=(out_b or b"").decode("utf-8", errors="replace"),
            stderr=(err_b or b"").decode("utf-8", errors="replace"),
        )

    # -- files --------------------------------------------------------------

    def read_file(self, path: str) -> str:
        result = self.exec(["cat", path])
        if result.exit_code != 0:
            raise RuntimeError(
                f"could not read {path!r} in sandbox: {result.stderr.strip()}"
            )
        return result.stdout

    def write_file(self, path: str, content: str) -> None:
        # Base64 round-trip: safe for any content, no heredoc quoting risk.
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        script = (
            f"import base64, pathlib; "
            f"pathlib.Path({path!r}).write_bytes(base64.b64decode({encoded!r}))"
        )
        result = self.exec(["python", "-c", script])
        if result.exit_code != 0:
            raise RuntimeError(
                f"could not write {path!r} in sandbox: {result.stderr.strip()}"
            )

    # -- network ------------------------------------------------------------

    def http_get(self, url: str, timeout: int = 10) -> tuple[int, str]:
        # In-container urllib: no curl dependency assumed in the image.
        script = (
            "import sys, urllib.request, urllib.error\n"
            "try:\n"
            f"    r = urllib.request.urlopen({url!r}, timeout={int(timeout)})\n"
            "    body = r.read().decode('utf-8', errors='replace')\n"
            "    print(r.status)\n"
            "    print(body)\n"
            "except urllib.error.HTTPError as e:\n"
            "    print(e.code)\n"
            "    print(e.read().decode('utf-8', errors='replace'))\n"
            "except Exception as e:\n"
            "    print(0)\n"
            f"    print('http_get failed: ' + str(e))\n"
        )
        result = self.exec(["python", "-c", script])
        if result.exit_code != 0:
            return 0, result.stderr.strip()
        lines = result.stdout.split("\n", 1)
        try:
            status = int(lines[0].strip())
        except (ValueError, IndexError):
            return 0, result.stdout
        body = lines[1] if len(lines) > 1 else ""
        return status, body

    def scan_ports(self, host: str, ports: list[int]) -> list[dict]:
        # Prefer nmap when the image has it; fall back to pure-Python sockets.
        probe = self.exec(["sh", "-c", "command -v nmap"])
        if probe.exit_code == 0 and probe.stdout.strip():
            return self._scan_ports_nmap(host, ports)
        return self._scan_ports_socket(host, ports)

    def _scan_ports_nmap(self, host: str, ports: list[int]) -> list[dict]:
        port_list = ",".join(str(p) for p in ports)
        result = self.exec(
            ["nmap", "-Pn", "-p", port_list, "-oG", "-", host]
        )
        open_ports: dict[int, str] = {}
        for line in result.stdout.splitlines():
            # Grepable format: "Host: 1.2.3.4 ()  Ports: 22/open/tcp//ssh///"
            if "Ports:" not in line:
                continue
            for entry in line.split("Ports:", 1)[1].strip().split(","):
                fields = entry.strip().split("/")
                if len(fields) >= 5 and fields[1] == "open":
                    try:
                        open_ports[int(fields[0])] = fields[4] or _service_name(
                            int(fields[0])
                        )
                    except ValueError:
                        continue
        return [
            {
                "port": p,
                "open": p in open_ports,
                "service": open_ports.get(p, _service_name(p)),
            }
            for p in ports
        ]

    def _scan_ports_socket(self, host: str, ports: list[int]) -> list[dict]:
        script = (
            "import json, socket\n"
            "out = []\n"
            f"for p in {list(ports)!r}:\n"
            "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "    s.settimeout(2)\n"
            "    try:\n"
            f"        open_ = s.connect_ex(({host!r}, p)) == 0\n"
            "    except Exception:\n"
            "        open_ = False\n"
            "    finally:\n"
            "        s.close()\n"
            "    out.append({'port': p, 'open': open_})\n"
            "print(json.dumps(out))\n"
        )
        result = self.exec(["python", "-c", script])
        if result.exit_code != 0:
            return [
                {"port": p, "open": False, "service": _service_name(p)}
                for p in ports
            ]
        try:
            found = {row["port"]: row["open"] for row in json.loads(result.stdout)}
        except (ValueError, KeyError, TypeError):
            found = {}
        return [
            {
                "port": p,
                "open": bool(found.get(p, False)),
                "service": _service_name(p),
            }
            for p in ports
        ]

    @classmethod
    def is_available(cls) -> bool:
        try:
            import docker

            return bool(docker.from_env().ping())
        except Exception:  # noqa: BLE001 - unavailable means False, not an error
            return False


# ---------------------------------------------------------------------------
# Local (unsafe, opt-in only)
# ---------------------------------------------------------------------------


class LocalRuntime(BaseRuntime):
    """Subprocess-based runtime on the host. UNSAFE -- opt-in only.

    Construction requires ``allow_unsafe=True`` and prints a loud warning.
    Only ever point this at a disposable lab machine / VM you own.
    """

    name = "local"

    def __init__(self, workdir: str | Path = ".", allow_unsafe: bool = False):
        if not allow_unsafe:
            raise RuntimeError(
                "LocalRuntime runs commands on YOUR HOST and is disabled by "
                "default. Pass allow_unsafe=True (CLI flag --unsafe-local) "
                "only on a disposable lab machine you own."
            )
        print(
            "\n"
            "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n"
            "!!! WARNING: LocalRuntime is ACTIVE -- commands will run on   !!!\n"
            "!!! YOUR HOST, not in a sandbox. Only use this on a           !!!\n"
            "!!! disposable lab machine. Destructive commands can damage   !!!\n"
            "!!! your system.                                              !!!\n"
            "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n",
            file=sys.stderr,
            flush=True,
        )
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)

    def start(self) -> None:
        return None

    def stop(self) -> None:
        return None

    def exec(self, cmd: str | list[str], timeout: int = 60) -> ExecResult:
        try:
            completed = subprocess.run(
                cmd,
                shell=isinstance(cmd, str),
                cwd=self.workdir,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            return ExecResult(
                exit_code=124,
                stdout=exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
                stderr=f"command timed out after {timeout}s",
            )
        return ExecResult(
            exit_code=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )

    def read_file(self, path: str) -> str:
        target = self._resolve(path)
        try:
            return target.read_text(encoding="utf-8")
        except OSError as exc:
            raise RuntimeError(f"could not read {path!r}: {exc}") from exc

    def write_file(self, path: str, content: str) -> None:
        target = self._resolve(path)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        except OSError as exc:
            raise RuntimeError(f"could not write {path!r}: {exc}") from exc

    def _resolve(self, path: str) -> Path:
        p = Path(path)
        return p if p.is_absolute() else self.workdir / p

    def http_get(self, url: str, timeout: int = 10) -> tuple[int, str]:
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001
            return 0, str(exc)

    def scan_ports(self, host: str, ports: list[int]) -> list[dict]:
        results: list[dict] = []
        for port in ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            try:
                is_open = sock.connect_ex((host, port)) == 0
            except OSError:
                is_open = False
            finally:
                sock.close()
            results.append(
                {"port": port, "open": is_open, "service": _service_name(port)}
            )
        return results

    @classmethod
    def is_available(cls) -> bool:
        return True


# ---------------------------------------------------------------------------
# Mock (tests)
# ---------------------------------------------------------------------------


@dataclass
class MockRuntime(BaseRuntime):
    """Scripted runtime for tests.

    ``script`` maps a command substring to the :class:`ExecResult` returned
    when the joined command contains it. Unmatched commands return
    ``ExecResult(0, "mock: <cmd>")``. ``script_ports`` maps a port number
    to a scripted ``{"open": bool, "service": str}`` entry; without it every
    scanned port reports closed.
    """

    script: dict[str, ExecResult] | None = None
    script_ports: dict[int, dict] | None = None
    name: str = "mock"

    _files: dict[str, str] = field(default_factory=dict, init=False, repr=False)

    def start(self) -> None:
        return None

    def stop(self) -> None:
        return None

    def exec(self, cmd: str | list[str], timeout: int = 60) -> ExecResult:
        joined = self._join_cmd(cmd)
        for needle, result in (self.script or {}).items():
            if needle in joined:
                return result
        return ExecResult(0, f"mock: {joined}")

    def read_file(self, path: str) -> str:
        if path in self._files:
            return self._files[path]
        result = self.exec(f"cat {shlex.quote(path)}")
        if result.exit_code != 0:
            raise RuntimeError(
                f"could not read {path!r} in mock runtime: {result.stderr.strip()}"
            )
        return result.stdout

    def write_file(self, path: str, content: str) -> None:
        self._files[path] = content
        self.exec(f"write {shlex.quote(path)}")

    def http_get(self, url: str, timeout: int = 10) -> tuple[int, str]:
        for needle, result in (self.script or {}).items():
            if needle in url:
                return 200, result.stdout
        return 200, f"mock: {url}"

    def scan_ports(self, host: str, ports: list[int]) -> list[dict]:
        results: list[dict] = []
        for port in ports:
            entry = (self.script_ports or {}).get(port)
            if entry is not None:
                results.append(
                    {
                        "port": port,
                        "open": bool(entry.get("open", False)),
                        "service": entry.get("service", _service_name(port)),
                    }
                )
            else:
                results.append(
                    {"port": port, "open": False, "service": _service_name(port)}
                )
        return results

    @classmethod
    def is_available(cls) -> bool:
        return True


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


def make_runtime(kind: str, **kw: Any) -> BaseRuntime:
    """Build a runtime. ``kind`` is ``"docker"`` | ``"local"`` | ``"mock"``."""
    if kind == "docker":
        return DockerRuntime(**kw)
    if kind == "local":
        return LocalRuntime(**kw)
    if kind == "mock":
        return MockRuntime(**kw)
    raise ValueError(f"unknown runtime kind: {kind!r}")
