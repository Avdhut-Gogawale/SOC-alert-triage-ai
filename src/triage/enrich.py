"""Phase 6: IOC extraction, threat-intel enrichment (VT + AbuseIPDB), SQLite cache, and asset context."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Literal

import requests
import yaml
from pydantic import BaseModel, Field

from triage.dedup import Incident

Criticality = Literal["critical", "high", "medium", "low"]
EnrichStatus = Literal["ok", "unavailable", "no_public_iocs"]

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"\bhttps?://[^\s<>\"']+")
_HASH_RE = re.compile(r"\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|gov|edu|ru|cn|xyz|top|info|biz)\b"
)

VT_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


class ExtractedIOCs(BaseModel):
    """Refanged IOCs extracted from an incident."""

    ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    hashes: list[str] = Field(default_factory=list)


class ProviderLookupResult(BaseModel):
    """Result from a single threat-intel provider for one IP."""

    status: Literal["ok", "unavailable"]
    malicious_count: int | None = None
    abuse_confidence_score: int | None = None
    error: str | None = None


class IPEnrichment(BaseModel):
    """Combined enrichment for a single public IP."""

    ip: str
    status: Literal["ok", "unavailable"]
    vt_malicious: int | None = None
    abuse_score: int | None = None
    errors: list[str] = Field(default_factory=list)


class EnrichmentResult(BaseModel):
    """Full Phase 6 enrichment output for an incident."""

    status: EnrichStatus
    asset_criticality: Criticality = "low"
    extracted_iocs: ExtractedIOCs = Field(default_factory=ExtractedIOCs)
    ip_results: list[IPEnrichment] = Field(default_factory=list)
    max_vt_malicious: int = 0
    max_abuse_score: int = 0


@dataclass(frozen=True)
class AssetConfig:
    """Loaded asset criticality mapping."""

    default_criticality: Criticality
    assets: dict[str, Criticality]


def load_assets(path: Path) -> AssetConfig:
    """Load asset criticality mappings from config/assets.yaml."""
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    default_crit: Criticality = raw.get("default_criticality", "low")
    assets: dict[str, Criticality] = {}
    for name, info in (raw.get("assets") or {}).items():
        if isinstance(info, dict) and info.get("criticality"):
            assets[str(name)] = info["criticality"]
        elif isinstance(info, str):
            assets[str(name)] = info  # type: ignore[assignment]
    return AssetConfig(default_criticality=default_crit, assets=assets)


def get_asset_criticality(agent_name: str, config: AssetConfig) -> Criticality:
    """Return configured criticality for an agent name."""
    return config.assets.get(agent_name, config.default_criticality)


def refang_text(text: str) -> str:
    """Convert defanged indicators (hxxp, [.]) back to standard form."""
    s = text.replace("hxxps://", "https://").replace("hxxp://", "http://")
    s = s.replace("hXXps://", "https://").replace("hXXp://", "http://")
    s = s.replace("[.]", ".")
    return s


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a valid, globally routable IP address."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        addr.is_private
        or addr.is_reserved
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
    )


def _dedup_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def extract_iocs(incident: Incident) -> ExtractedIOCs:
    """Extract public IPs, URLs, domains, and hashes from an incident."""
    parts = list(incident.iocs)
    if incident.src_ip:
        parts.append(incident.src_ip)
    if incident.sample_full_log:
        parts.append(incident.sample_full_log)
    text = refang_text(" ".join(parts))

    ips = _dedup_preserve([ip for ip in _IP_RE.findall(text) if is_public_ip(ip)])
    urls = _dedup_preserve(_URL_RE.findall(text))
    domains = _dedup_preserve(_DOMAIN_RE.findall(text))
    hashes = _dedup_preserve(_HASH_RE.findall(text))
    return ExtractedIOCs(ips=ips, domains=domains, urls=urls, hashes=hashes)


class EnrichmentCache:
    """SQLite TTL cache for threat-intel lookups."""

    def __init__(self, db_path: Path, ttl_seconds: int = 86400) -> None:
        self.db_path = Path(db_path)
        self.ttl_seconds = ttl_seconds
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS intel_cache (
                    provider TEXT NOT NULL,
                    indicator TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    fetched_at REAL NOT NULL,
                    PRIMARY KEY (provider, indicator)
                )
                """
            )

    def get(
        self, provider: str, indicator: str, now: float | None = None
    ) -> dict[str, Any] | None:
        ts = time.time() if now is None else now
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT payload, fetched_at FROM intel_cache WHERE provider=? AND indicator=?",
                (provider, indicator),
            ).fetchone()
        if not row:
            return None
        payload_str, fetched_at = row
        if ts - float(fetched_at) > self.ttl_seconds:
            return None
        return json.loads(payload_str)

    def set(
        self,
        provider: str,
        indicator: str,
        payload: dict[str, Any],
        now: float | None = None,
    ) -> None:
        ts = time.time() if now is None else now
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO intel_cache (provider, indicator, payload, fetched_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(provider, indicator)
                DO UPDATE SET payload=excluded.payload, fetched_at=excluded.fetched_at
                """,
                (provider, indicator, json.dumps(payload), ts),
            )


def _request_with_retry(
    session: requests.Session,
    url: str,
    headers: dict[str, str],
    params: dict[str, Any] | None = None,
    timeout: float = 10.0,
    max_retries: int = 2,
    backoff_seconds: float = 2.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> requests.Response:
    for attempt in range(max_retries + 1):
        resp = session.get(url, headers=headers, params=params, timeout=timeout)
        if resp.status_code != 429 or attempt == max_retries:
            return resp
        sleep_fn(backoff_seconds * (2**attempt))
    return resp  # pragma: no cover


def lookup_virustotal_ip(
    ip: str,
    api_key: str | None,
    session: requests.Session,
    cache: EnrichmentCache | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    request_delay: float = 0.0,
) -> ProviderLookupResult:
    """Query VirusTotal v3 IP endpoint with caching and 429 retry."""
    if cache is not None:
        cached = cache.get("virustotal", ip)
        if cached is not None:
            return ProviderLookupResult.model_validate(cached)

    if not api_key:
        return ProviderLookupResult(status="unavailable", error="VT_API_KEY not set")

    if request_delay > 0:
        sleep_fn(request_delay)

    try:
        resp = _request_with_retry(
            session,
            VT_IP_URL.format(ip=ip),
            headers={"x-apikey": api_key},
            sleep_fn=sleep_fn,
        )
        if resp.status_code != 200:
            return ProviderLookupResult(
                status="unavailable", error=f"VT HTTP {resp.status_code}"
            )
        stats = (
            resp.json()
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        malicious = int(stats.get("malicious", 0))
        result = ProviderLookupResult(status="ok", malicious_count=malicious)
        if cache is not None:
            cache.set("virustotal", ip, result.model_dump())
        return result
    except (requests.RequestException, ValueError, TypeError) as exc:
        return ProviderLookupResult(status="unavailable", error=str(exc))


def lookup_abuseipdb_ip(
    ip: str,
    api_key: str | None,
    session: requests.Session,
    cache: EnrichmentCache | None = None,
    max_age_days: int = 90,
    sleep_fn: Callable[[float], None] = time.sleep,
    request_delay: float = 0.0,
) -> ProviderLookupResult:
    """Query AbuseIPDB v2 check endpoint with caching and 429 retry."""
    if cache is not None:
        cached = cache.get("abuseipdb", ip)
        if cached is not None:
            return ProviderLookupResult.model_validate(cached)

    if not api_key:
        return ProviderLookupResult(
            status="unavailable", error="ABUSEIPDB_API_KEY not set"
        )

    if request_delay > 0:
        sleep_fn(request_delay)

    try:
        resp = _request_with_retry(
            session,
            ABUSEIPDB_CHECK_URL,
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": max_age_days},
            sleep_fn=sleep_fn,
        )
        if resp.status_code != 200:
            return ProviderLookupResult(
                status="unavailable", error=f"AbuseIPDB HTTP {resp.status_code}"
            )
        score = int(resp.json().get("data", {}).get("abuseConfidenceScore", 0))
        result = ProviderLookupResult(status="ok", abuse_confidence_score=score)
        if cache is not None:
            cache.set("abuseipdb", ip, result.model_dump())
        return result
    except (requests.RequestException, ValueError, TypeError) as exc:
        return ProviderLookupResult(status="unavailable", error=str(exc))


def enrich_incident(
    incident: Incident,
    asset_config: AssetConfig,
    cache: EnrichmentCache | None = None,
    session: requests.Session | None = None,
    vt_api_key: str | None = None,
    abuse_api_key: str | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    request_delay: float = 0.0,
) -> EnrichmentResult:
    """Enrich an incident with asset criticality and public-IP threat intel."""
    criticality = get_asset_criticality(incident.agent_name, asset_config)
    extracted = extract_iocs(incident)

    if not extracted.ips:
        return EnrichmentResult(
            status="no_public_iocs",
            asset_criticality=criticality,
            extracted_iocs=extracted,
        )

    vt_key = vt_api_key if vt_api_key is not None else os.getenv("VT_API_KEY")
    ab_key = abuse_api_key if abuse_api_key is not None else os.getenv("ABUSEIPDB_API_KEY")
    http_session = session or requests.Session()

    ip_results: list[IPEnrichment] = []
    any_unavailable = False
    max_vt = 0
    max_abuse = 0

    for ip in extracted.ips:
        vt_res = lookup_virustotal_ip(
            ip, vt_key, http_session, cache=cache, sleep_fn=sleep_fn, request_delay=request_delay
        )
        ab_res = lookup_abuseipdb_ip(
            ip, ab_key, http_session, cache=cache, sleep_fn=sleep_fn, request_delay=request_delay
        )
        errors = [e for e in (vt_res.error, ab_res.error) if e]
        ip_status: Literal["ok", "unavailable"] = (
            "ok" if (vt_res.status == "ok" and ab_res.status == "ok") else "unavailable"
        )
        if ip_status == "unavailable":
            any_unavailable = True
        if vt_res.malicious_count is not None:
            max_vt = max(max_vt, vt_res.malicious_count)
        if ab_res.abuse_confidence_score is not None:
            max_abuse = max(max_abuse, ab_res.abuse_confidence_score)

        ip_results.append(
            IPEnrichment(
                ip=ip,
                status=ip_status,
                vt_malicious=vt_res.malicious_count,
                abuse_score=ab_res.abuse_confidence_score,
                errors=errors,
            )
        )

    overall_status: EnrichStatus = "unavailable" if any_unavailable else "ok"
    return EnrichmentResult(
        status=overall_status,
        asset_criticality=criticality,
        extracted_iocs=extracted,
        ip_results=ip_results,
        max_vt_malicious=max_vt,
        max_abuse_score=max_abuse,
    )
