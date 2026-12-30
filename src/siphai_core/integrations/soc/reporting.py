"""Incident report generation and IOC export helpers built on Case/Alert providers."""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from siphai_core.core.interfaces.alert_provider import AlertProvider
from siphai_core.core.interfaces.case_provider import CaseProvider

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"https?://[^\s<>\"')]+")
_SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
_MD5_RE = re.compile(r"\b[0-9a-fA-F]{32}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|gov|edu|info|biz|ru|cn|xyz|top|dev|app|co|me|cc|tk)\b", re.IGNORECASE)


def _extract_iocs_from_text(text: str) -> dict[str, set[str]]:
    iocs: dict[str, set[str]] = {
        "ips": set(),
        "domains": set(),
        "urls": set(),
        "hashes": set(),
    }
    for candidate in _IPV4_RE.findall(text):
        try:
            ipaddress.ip_address(candidate)
            iocs["ips"].add(candidate)
        except ValueError:
            continue
    for url in _URL_RE.findall(text):
        iocs["urls"].add(url.rstrip(".,;:"))
    for h in _SHA256_RE.findall(text):
        iocs["hashes"].add(h.lower())
    for h in _MD5_RE.findall(text):
        iocs["hashes"].add(h.lower())
    for dom in _DOMAIN_RE.findall(text):
        iocs["domains"].add(dom.lower())
    return iocs


def _merge_iocs(target: dict[str, set[str]], other: dict[str, set[str]]) -> None:
    for key, values in target.items():
        values.update(other.get(key, set()))


def _extract_iocs_from_alert(alert: dict[str, Any]) -> dict[str, set[str]]:
    iocs: dict[str, set[str]] = {
        "ips": set(),
        "domains": set(),
        "urls": set(),
        "hashes": set(),
    }
    for section, field in (("source", "ip"), ("destination", "ip"), ("client", "ip")):
        val = (alert.get(section) or {}).get(field) if isinstance(alert.get(section), dict) else None
        if isinstance(val, str) and val.strip():
            iocs["ips"].add(val.strip())

    for section, field in (("destination", "domain"), ("url", "domain")):
        val = (alert.get(section) or {}).get(field) if isinstance(alert.get(section), dict) else None
        if isinstance(val, str) and val.strip():
            iocs["domains"].add(val.strip().lower())

    dns_q = (alert.get("dns") or {}).get("question") if isinstance(alert.get("dns"), dict) else None
    if isinstance(dns_q, dict) and isinstance(dns_q.get("name"), str):
        iocs["domains"].add(dns_q["name"].strip().lower())

    url_full = (alert.get("url") or {}).get("full") if isinstance(alert.get("url"), dict) else None
    if isinstance(url_full, str) and url_full.strip():
        iocs["urls"].add(url_full.strip())

    file_hash = (alert.get("file") or {}).get("hash") if isinstance(alert.get("file"), dict) else None
    if isinstance(file_hash, dict):
        for algo in ("sha256", "sha1", "md5"):
            val = file_hash.get(algo)
            if isinstance(val, str) and val.strip():
                iocs["hashes"].add(val.strip().lower())

    return iocs


def _stix_pattern(ioc_type: str, value: str) -> str:
    escaped = value.replace("'", "\\'")
    if ioc_type == "ips":
        return f"[ipv4-addr:value = '{escaped}']"
    if ioc_type == "domains":
        return f"[domain-name:value = '{escaped}']"
    if ioc_type == "urls":
        return f"[url:value = '{escaped}']"
    if len(value) == 64:
        return f"[file:hashes.'SHA-256' = '{escaped}']"
    if len(value) == 40:
        return f"[file:hashes.'SHA-1' = '{escaped}']"
    return f"[file:hashes.MD5 = '{escaped}']"


class ReportService:
    """Generate structured incident reports and IOC exports from live case/alert data."""

    @staticmethod
    async def _load_case_context(
        case_provider: CaseProvider,
        alert_provider: AlertProvider,
        case_id: str,
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]], list[dict[str, Any]]]:
        case = await case_provider.get_case(case_id)
        if case is None:
            return None, [], []
        comments = await case_provider.list_comments(case_id, page=1, page_size=100)
        refs = case.get("references") or []
        alerts: list[dict[str, Any]] = []
        for ref in refs:
            if isinstance(ref, dict) and ref.get("type") == "alert" and ref.get("id"):
                alert = await alert_provider.get_alert_by_id(str(ref["id"]))
                if alert is not None:
                    alerts.append(alert)
        return case, comments, alerts

    async def generate_incident_report(
        self,
        case_provider: CaseProvider,
        alert_provider: AlertProvider,
        case_id: str,
        audience_type: str = "technical",
    ) -> dict[str, Any]:
        """Generate a structured JSON + Markdown incident report for a case."""
        case, comments, alerts = await self._load_case_context(
            case_provider, alert_provider, case_id
        )
        if case is None:
            return {"source": "reporting", "error": "case_not_found", "case_id": case_id}

        meta = case.get("cases") or {}
        title = str(meta.get("title", "Untitled Case"))
        description = str(meta.get("description", ""))
        severity = meta.get("severity")
        status = meta.get("status")
        created_at = meta.get("created_at")

        iocs = _extract_iocs_from_text(description)
        for comment in comments:
            text = str((comment.get("attachment") or {}).get("comment", ""))
            _merge_iocs(iocs, _extract_iocs_from_text(text))
        for alert in alerts:
            _merge_iocs(iocs, _extract_iocs_from_alert(alert))

        ioc_summary = {k: sorted(v) for k, v in iocs.items()}
        generated_at = datetime.now(UTC).isoformat()

        lines = [
            f"# Incident Report: {title}",
            f"- **Case ID:** `{case_id}`",
            f"- **Audience:** {audience_type}",
            f"- **Severity:** {severity}",
            f"- **Status:** {status}",
            f"- **Created:** {created_at}",
            f"- **Generated:** {generated_at}",
            "",
            "## Summary",
            description or "_No description provided._",
            "",
            f"## Linked Alerts ({len(alerts)})",
        ]
        for alert in alerts:
            rule_name = (alert.get("kibana") or {}).get("alert", {}).get("rule", {}).get("name") or alert.get("rule_name", "Alert")
            lines.append(f"- `{alert.get('_id', 'n/a')}` — {rule_name}")

        lines.append("")
        lines.append(f"## Analyst Comments ({len(comments)})")
        for comment in comments:
            author = (comment.get("created_by") or {}).get("username", "unknown")
            text = (comment.get("attachment") or {}).get("comment", "")
            lines.append(f"- **{author}:** {text}")

        if audience_type.lower() != "executive":
            lines.append("")
            lines.append("## Extracted IOCs")
            for kind, values in ioc_summary.items():
                if values:
                    lines.append(f"- **{kind}:** {', '.join(values)}")

        return {
            "source": "reporting",
            "case_id": case_id,
            "audience_type": audience_type,
            "generated_at": generated_at,
            "summary": {
                "title": title,
                "severity": severity,
                "status": status,
                "alert_count": len(alerts),
                "comment_count": len(comments),
            },
            "iocs": ioc_summary,
            "markdown": "\n".join(lines),
        }

    async def export_iocs(
        self,
        case_provider: CaseProvider,
        alert_provider: AlertProvider,
        case_id: str,
        fmt: str = "json",
    ) -> dict[str, Any]:
        """Extract and export IOCs from a case and its linked alerts (json | csv | stix)."""
        normalized_fmt = fmt.strip().lower()
        if normalized_fmt not in {"json", "csv", "stix"}:
            return {"source": "reporting", "error": f"unsupported_format:{fmt}"}

        case, comments, alerts = await self._load_case_context(
            case_provider, alert_provider, case_id
        )
        if case is None:
            return {"source": "reporting", "error": "case_not_found", "case_id": case_id}

        meta = case.get("cases") or {}
        iocs = _extract_iocs_from_text(str(meta.get("description", "")))
        for comment in comments:
            text = str((comment.get("attachment") or {}).get("comment", ""))
            _merge_iocs(iocs, _extract_iocs_from_text(text))
        for alert in alerts:
            _merge_iocs(iocs, _extract_iocs_from_alert(alert))

        ioc_lists = {k: sorted(v) for k, v in iocs.items()}
        total = sum(len(v) for v in ioc_lists.values())

        if normalized_fmt == "json":
            return {
                "source": "reporting",
                "case_id": case_id,
                "format": "json",
                "total": total,
                "iocs": ioc_lists,
            }

        if normalized_fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["type", "value", "case_id"])
            for kind, values in ioc_lists.items():
                for val in values:
                    writer.writerow([kind.rstrip("s"), val, case_id])
            return {
                "source": "reporting",
                "case_id": case_id,
                "format": "csv",
                "total": total,
                "content": buf.getvalue(),
            }

        now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        objects: list[dict[str, Any]] = []
        for kind, values in ioc_lists.items():
            for val in values:
                objects.append(
                    {
                        "type": "indicator",
                        "spec_version": "2.1",
                        "id": f"indicator--{uuid4()}",
                        "created": now,
                        "modified": now,
                        "name": f"{kind.rstrip('s').upper()}: {val}",
                        "pattern": _stix_pattern(kind, val),
                        "pattern_type": "stix",
                        "valid_from": now,
                    }
                )
        bundle = {
            "type": "bundle",
            "id": f"bundle--{uuid4()}",
            "objects": objects,
        }
        return {
            "source": "reporting",
            "case_id": case_id,
            "format": "stix",
            "total": total,
            "bundle": bundle,
        }
