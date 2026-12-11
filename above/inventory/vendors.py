"""MAC vendor lookup for ABOVE 3.0.

Uses the bundled OUI database with optional local overrides.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Optional

from above.core.logger import get_logger

logger = get_logger("inventory.vendors")


def _normalize_mac(mac: str) -> str:
    return mac.replace(":", "").replace("-", "").replace(".", "").upper().strip()


def _oui_prefix(mac: str) -> str:
    return _normalize_mac(mac)[:6]


class VendorLookup:
    """Vendor lookup with optional overrides and caching."""

    def __init__(self, extra_db_path: str | Path | None = None) -> None:
        self._overrides: dict[str, str] = {}
        self._bundled_loaded = False
        self._bundled: dict[str, str] = {}
        if extra_db_path:
            self.load_overrides(extra_db_path)

    def _ensure_bundled(self) -> None:
        if self._bundled_loaded:
            return
        try:
            from above.above_oui_dict import above_oui

            self._bundled = above_oui  # type: ignore[assignment]
        except Exception as exc:
            logger.warning("Failed to load bundled OUI database: %s", exc)
            self._bundled = {}
        self._bundled_loaded = True

    def load_overrides(self, path: str | Path) -> int:
        """Load vendor overrides from JSON/CSV file. Returns number of entries loaded."""
        p = Path(path)
        if not p.exists():
            return 0
        count = 0
        try:
            if p.suffix.lower() == ".json":
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for k, v in data.items():
                        prefix = _oui_prefix(str(k))
                        if len(prefix) == 6:
                            self._overrides[prefix] = str(v)
                            count += 1
            elif p.suffix.lower() == ".csv":
                with p.open("r", encoding="utf-8", newline="") as f:
                    reader = csv.DictReader(f)
                    for row in reader:
                        prefix = _oui_prefix(row.get("prefix") or row.get("oui") or row.get("mac") or "")
                        vendor = row.get("vendor") or row.get("name") or row.get("organization") or ""
                        if len(prefix) == 6 and vendor:
                            self._overrides[prefix] = vendor.strip()
                            count += 1
            else:
                # Try JSON then CSV.
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        for k, v in data.items():
                            prefix = _oui_prefix(str(k))
                            if len(prefix) == 6:
                                self._overrides[prefix] = str(v)
                                count += 1
                except Exception:
                    pass
        except Exception as exc:
            logger.warning("Failed to load vendor overrides from %s: %s", p, exc)
        if count:
            logger.info("Loaded %s vendor overrides from %s", count, p)
        return count

    def lookup(self, mac: str) -> str:
        """Return vendor name for a MAC address (or 'Unknown')."""
        prefix = _oui_prefix(mac)
        if len(prefix) != 6:
            return "Unknown"
        if prefix in self._overrides:
            return self._overrides[prefix]
        self._ensure_bundled()
        return self._bundled.get(prefix, "Unknown")

    def lookup_cached(self, mac: str) -> str:
        """Cached lookup wrapper (safe for repeated inventory use)."""
        # Simple bounded cache per instance.
        cache = getattr(self, "_lookup_cache", None)
        if cache is None:
            cache = {}
            self._lookup_cache = cache  # type: ignore[attr-defined]
        key = _oui_prefix(mac)
        if key in cache:
            return cache[key]
        value = self.lookup(mac)
        if len(cache) >= 8192:
            # drop oldest-ish entries (arbitrary) to bound memory
            for k in list(cache.keys())[:1024]:
                cache.pop(k, None)
        cache[key] = value
        return value

    def lookup_optional(self, mac: str) -> Optional[str]:
        vendor = self.lookup(mac)
        return None if vendor == "Unknown" else vendor

    def stats(self) -> dict[str, int]:
        self._ensure_bundled()
        return {
            "bundled_entries": len(self._bundled),
            "override_entries": len(self._overrides),
        }
