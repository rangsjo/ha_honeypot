"""IPs that don't raise alerts. From the add-on options (everything is ignored),
plus the ones ignored from a notification or the panel (kept in /data/ignored.json)
with one of two scopes: "all", or "scans" (only ARP sweeps, lookups and pings;
connections and logins still alert)."""

import ipaddress
import json
import logging
from pathlib import Path

log = logging.getLogger(__name__)

SCOPES = ("all", "scans")
SCAN_KINDS = ("discovery", "lookup")


class IgnoreList:
    def __init__(self, path: Path | None, static: list[str] | None = None):
        self._path = path
        self.static = set(static or [])
        self.dynamic: set[str] = set()   # everything ignored
        self.scans: set[str] = set()     # only discovery ignored
        if path and path.exists():
            try:
                data = json.loads(path.read_text())
                if isinstance(data, list):  # up to 1.5.0
                    data = {"all": data}
                self.dynamic = set(data.get("all", []))
                self.scans = set(data.get("scans", []))
            except (OSError, ValueError, AttributeError, TypeError) as e:
                log.warning("Could not read %s: %s", path, e)

    def __contains__(self, ip: str) -> bool:
        """Is everything from ip ignored?"""
        return ip in self.static or ip in self.dynamic

    def ignores(self, ip: str, kind: str) -> bool:
        return ip in self or (kind in SCAN_KINDS and ip in self.scans)

    def _save(self) -> None:
        if self._path:
            self._path.write_text(json.dumps({"all": sorted(self.dynamic), "scans": sorted(self.scans)}))

    def add(self, ip: str, scope: str = "all") -> str:
        if scope not in SCOPES:
            raise ValueError(f"unknown ignore scope {scope!r}")
        ip = str(ipaddress.ip_address(ip))
        self.dynamic.discard(ip)
        self.scans.discard(ip)
        (self.dynamic if scope == "all" else self.scans).add(ip)
        self._save()
        log.info("Ignoring %s from %s from now on", "everything" if scope == "all" else "scans", ip)
        return ip

    def remove(self, ip: str) -> None:
        self.dynamic.discard(ip)
        self.scans.discard(ip)
        self._save()

    def as_dict(self) -> dict:
        return {"options": sorted(self.static), "ignored": sorted(self.dynamic),
                "ignored_scans": sorted(self.scans)}
