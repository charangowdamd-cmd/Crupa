"""Optional local GeoIP lookups that safely degrade when data is unavailable."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any


class GeoIPEnricher:
    """Read a user-provided MaxMind database and add compact location metadata."""

    def __init__(self, database_path: str | Path | None = None) -> None:
        self.reader = None
        self.error = None
        if not database_path:
            return
        try:
            import geoip2.database

            self.reader = geoip2.database.Reader(str(database_path))
        except Exception as exc:  # Optional runtime library/data must never break scans.
            self.error = str(exc)

    def lookup(self, address: str) -> dict[str, Any] | None:
        """Return city/country/ASN fields, or None when unavailable or unresolvable."""
        if self.reader is None:
            return None
        try:
            response = self.reader.city(address)
            result = {
                "country": response.country.iso_code,
                "country_name": response.country.name,
                "city": response.city.name,
            }
            try:
                asn = self.reader._db_reader.get(address)
                if asn:
                    result["asn"] = asn.get("autonomous_system_number")
                    result["organization"] = asn.get("autonomous_system_organization")
            except Exception:
                pass
            return {key: value for key, value in result.items() if value}
        except Exception:
            return None


@lru_cache(maxsize=4)
def get_geoip_enricher(database_path: str | None) -> GeoIPEnricher:
    """Cache a small number of local GeoIP readers for process lifetime."""
    return GeoIPEnricher(database_path)
