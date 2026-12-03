import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import random
import shutil
import signal
import socket
import tempfile
import time
import urllib.request
from contextlib import closing, suppress
from dataclasses import dataclass, field
from pathlib import Path


SOURCE_URL = (
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/"
    "main/verified/singbox.json"
)
MAX_DOWNLOAD = 4 * 1024 * 1024
HEALTH_INTERVAL = 30
REFRESH_INTERVAL = 900
DRAIN_TIMEOUT = 60
PROTOCOLS = ("http", "socks")
OUTBOUND_FIELDS = {
    "vless": ("uuid", "flow", "tls", "transport"),
    "vmess": ("uuid", "security", "alter_id", "tls", "transport"),
    "trojan": ("password", "tls", "transport"),
    "shadowsocks": ("method", "password"),
    "hysteria2": ("password", "tls", "obfs"),
    "tuic": ("uuid", "password", "tls", "congestion_control", "udp_relay_mode"),
}


@dataclass
class Settings:
    host: str
    ports: tuple[int, int]
    users: list[dict]
    cache: Path
    binary: str
    source: str
    probe: str
    limit: int

    @classmethod
    def load(cls):
        env = os.environ
        host = ipaddress.ip_address(env.get("V2KEEPER_LISTEN", "127.0.0.1"))
        ports = (int(env.get("V2KEEPER_HTTP_PORT", "8080")),
                 int(env.get("V2KEEPER_SOCKS_PORT", "1080")))
        if ports[0] == ports[1] or any(not 1024 <= port <= 65535 for port in ports):
            raise ValueError("HTTP and SOCKS need distinct ports between 1024 and 65535")
        username = env.get("V2KEEPER_USERNAME", "")
        password = env.get("V2KEEPER_PASSWORD", "")
        if bool(username) != bool(password) or (not host.is_loopback and not username):
            raise ValueError("set both credentials when sharing the proxy")
        if ":" in username or any(
            len(value.encode()) > 255 or any(not char.isprintable() for char in value)
            for value in (username, password)
        ):
            raise ValueError("invalid proxy credentials")
        binary = shutil.which(env.get("V2KEEPER_SING_BOX", "sing-box"))
        if not binary or not shutil.which("curl"):
            raise ValueError("sing-box and curl must be installed")
        source = env.get("V2KEEPER_SOURCE_URL", SOURCE_URL)
        probe = env.get("V2KEEPER_PROBE_URL", "https://www.gstatic.com/generate_204")
        if any(not url.startswith("https://") for url in (source, probe)):
            raise ValueError("subscription and probe URLs must use HTTPS")
        limit = int(env.get("V2KEEPER_POOL_SIZE", "64"))
        if not 1 <= limit <= 256:
            raise ValueError("candidate pool size must be between 1 and 256")
        users = [{"username": username, "password": password}] if username else []
        state = Path(env.get("STATE_DIRECTORY", ".v2keeper"))
        return cls(str(host), ports, users, state / "last-good.json",
                   binary, source, probe, limit)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def clean_tls(tls):
    result = {key: tls[key] for key in ("enabled", "server_name", "alpn", "insecure")
              if key in tls}
    for key, fields in (
        ("utls", ("enabled", "fingerprint")),
        ("reality", ("enabled", "public_key", "short_id")),
    ):
        if isinstance(tls.get(key), dict):
            result[key] = {name: tls[key][name] for name in fields if name in tls[key]}
    return result


def read_outbounds(document):
    unique = {}
    entries = document.get("outbounds") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise ValueError("subscription has no outbound list")
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("type"), str):
            continue
        fields = OUTBOUND_FIELDS.get(entry["type"])
        server, port = entry.get("server"), entry.get("server_port")
        if fields is None or not isinstance(server, str) or not server:
            continue
        if type(port) is not int or not 1 <= port <= 65535:
            continue
        try:
            address = ipaddress.ip_address(server)
        except ValueError:
            if "." not in server.rstrip(".") or server.rstrip(".").lower().endswith(
                (".localhost", ".local")
            ):
                continue
        else:
            if not address.is_global or address.is_multicast:
                continue
        outbound = {key: entry[key] for key in ("type", "server", "server_port", *fields)
                    if key in entry}
        if isinstance(outbound.get("tls"), dict):
            outbound["tls"] = clean_tls(outbound["tls"])
        unique[canonical(outbound)] = outbound
    if not unique:
        raise ValueError("subscription has no supported outbounds")
    return [unique[key] for key in sorted(unique)]


def download(url):
    with urllib.request.urlopen(url, timeout=10) as response:
        if not response.url.startswith("https://"):
            raise ValueError("subscription redirected away from HTTPS")
        data = response.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise ValueError("subscription is too large")
    return read_outbounds(json.loads(data))


def reserve_ports():
    with closing(socket.socket()) as http, closing(socket.socket()) as socks:
        sockets = (http, socks)
        for listener in sockets:
            listener.bind(("127.0.0.1", 0))
        return tuple(listener.getsockname()[1] for listener in sockets)


def make_config(settings, outbounds, ports):
    tagged = [dict(outbound, tag=f"node-{i}") for i, outbound in enumerate(outbounds)]
    return {
        "log": {"disabled": True},
        "dns": {"servers": [{"type": "local", "tag": "local"}]},
        "inbounds": [
            {"type": protocol, "listen": "127.0.0.1", "listen_port": port,
             "users": settings.users}
            for protocol, port in zip(PROTOCOLS, ports)
        ],
        "outbounds": [{
            "type": "urltest",
            "tag": "auto",
            "outbounds": [outbound["tag"] for outbound in tagged],
            "url": settings.probe,
            "interval": "30s",
            "tolerance": 100,
        }, *tagged],
        "route": {"final": "auto", "default_domain_resolver": "local"},
    }


async def probe(settings, port, scheme):
    credentials = b""
    if settings.users:
        user = settings.users[0]
        login = json.dumps(user["username"] + ":" + user["password"], ensure_ascii=False)
        credentials = f"proxy-user = {login}\n".encode()
    process = await asyncio.create_subprocess_exec(
        "curl", "-q", "--config", "-", "--silent", "--max-time", "5",
        "--noproxy", "", "--proxy", f"{scheme}://127.0.0.1:{port}",
        "--output", os.devnull, "--write-out", "%{http_code}", "--", settings.probe,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        output, _ = await process.communicate(credentials)
        return process.returncode == 0 and output == b"204"
    finally:
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.kill()
            await process.wait()


@dataclass
class Backend:
    process: asyncio.subprocess.Process
    ports: tuple[int, int]
    connections: set = field(default_factory=set)

    async def healthy(self, settings):
        if self.process.returncode is not None:
            return False
        results = await asyncio.gather(
            probe(settings, self.ports[0], "http"),
            probe(settings, self.ports[1], "socks5h"),
        )
        return all(results) and self.process.returncode is None

    async def stop(self):
        if self.process.returncode is None:
            with suppress(ProcessLookupError):
                self.process.terminate()
            try:
                await asyncio.wait_for(self.process.wait(), 3)
            except TimeoutError:
                with suppress(ProcessLookupError):
                    self.process.kill()
                await self.process.wait()

    async def retire(self):
        try:
            if self.connections:
                await asyncio.wait(self.connections.copy(), timeout=DRAIN_TIMEOUT)
        finally:
            await self.stop()


async def relay(reader, writer):
    while data := await reader.read(64 * 1024):
        writer.write(data)
        await writer.drain()
    writer.write_eof()


class Keeper:
    def __init__(self, settings):
        self.settings = settings
        self.active = None
        self.retiring = set()

    async def forward(self, index, reader, writer):
        backend = self.active
        task = asyncio.current_task()
        upstream = None
        if backend:
            backend.connections.add(task)
        try:
            if backend is None or backend.process.returncode is not None:
                return
            remote, upstream = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", backend.ports[index]), 3
            )
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(relay(reader, upstream))
                tasks.create_task(relay(remote, writer))
        except* (OSError, RuntimeError):
            pass
        finally:
            writer.close()
            if upstream:
                upstream.close()
            if backend:
                backend.connections.discard(task)

    async def activate(self, outbounds):
        ports = reserve_ports()
        with tempfile.TemporaryDirectory(prefix="v2keeper-") as directory:
            config = Path(directory) / "config.json"
            config.write_text(canonical(make_config(self.settings, outbounds, ports)),
                              encoding="utf-8")
            process = await asyncio.create_subprocess_exec(
                self.settings.binary, "run", "-c", str(config),
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
            candidate = Backend(process, ports)
            try:
                deadline = time.monotonic() + 25
                while process.returncode is None and time.monotonic() < deadline:
                    if await candidate.healthy(self.settings):
                        previous, self.active = self.active, candidate
                        if previous:
                            task = asyncio.create_task(previous.retire())
                            self.retiring.add(task)
                            task.add_done_callback(self.retiring.discard)
                        logging.info("Activated %d candidates; HTTP and SOCKS passed", len(outbounds))
                        return True
                    await asyncio.sleep(1)
                logging.warning("Candidate pool failed validation (sing-box exit: %s)",
                                process.returncode)
                return False
            finally:
                if self.active is not candidate:
                    await candidate.stop()

    def save_cache(self, outbounds):
        cache = self.settings.cache
        cache.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=cache.parent, delete=False) as temporary:
            path = Path(temporary.name)
            try:
                temporary.write(canonical({"outbounds": outbounds}).encode())
                temporary.close()
                path.replace(cache)
            finally:
                path.unlink(missing_ok=True)

    async def maintain(self):
        try:
            cached = json.loads(self.settings.cache.read_bytes())
            await self.activate(read_outbounds(cached)[:self.settings.limit])
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            logging.warning("Unable to load the last working pool")

        digest = None
        next_refresh = 0
        was_healthy = None
        while True:
            healthy = self.active is not None and await self.active.healthy(self.settings)
            if healthy != was_healthy:
                logging.info("Proxy health: %s", "available" if healthy else "unavailable")
                was_healthy = healthy
            if not healthy or time.monotonic() >= next_refresh:
                next_refresh = time.monotonic() + REFRESH_INTERVAL
                try:
                    available = await asyncio.to_thread(download, self.settings.source)
                    fingerprint = hashlib.sha256(canonical(available).encode()).digest()
                    if not healthy or fingerprint != digest:
                        pool = random.sample(available, min(len(available), self.settings.limit))
                        if await self.activate(pool):
                            digest = fingerprint
                            self.save_cache(pool)
                        else:
                            next_refresh = time.monotonic() + HEALTH_INTERVAL
                except (OSError, ValueError) as error:
                    logging.warning("Pool refresh failed (%s); will retry", type(error).__name__)
                    next_refresh = time.monotonic() + HEALTH_INTERVAL
            await asyncio.sleep(HEALTH_INTERVAL)

    async def run(self):
        servers = []
        try:
            for index, port in enumerate(self.settings.ports):
                servers.append(await asyncio.start_server(
                    lambda reader, writer, index=index: self.forward(index, reader, writer),
                    self.settings.host, port,
                ))
            logging.info("Listening on %s (HTTP %d, SOCKS %d)",
                         self.settings.host, *self.settings.ports)
            await self.maintain()
        finally:
            for server in servers:
                server.close()
            retiring = list(self.retiring)
            for task in retiring:
                task.cancel()
            await asyncio.gather(*retiring, return_exceptions=True)
            if self.active:
                await self.active.stop()


async def run_service(settings):
    task = asyncio.create_task(Keeper(settings).run())
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, task.cancel)
    with suppress(asyncio.CancelledError):
        await task


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        asyncio.run(run_service(Settings.load()))
    except (ValueError, OSError) as error:
        logging.error("%s", error)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
