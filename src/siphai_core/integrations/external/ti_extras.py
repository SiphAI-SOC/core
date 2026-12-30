"""Extended Threat Intelligence integrations (WHOIS/RDAP, SSL, NVD, CISA KEV, MITRE, VT, OTX, HIBP)."""

from __future__ import annotations

import ipaddress
import re
import time
from typing import Any

import httpx
import structlog

from siphai_core.core.config.settings import Settings
from siphai_core.integrations.external import status_error
from siphai_core.integrations.external.cache import RedisCache

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})$")

_FREEMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "ymail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "msn.com",
        "icloud.com",
        "me.com",
        "aol.com",
        "protonmail.com",
        "proton.me",
        "yandex.com",
        "mail.ru",
        "zoho.com",
    }
)

_DISPOSABLE_DOMAINS: frozenset[str] = frozenset(
    {
        "mailinator.com",
        "guerrillamail.com",
        "tempmail.com",
        "temp-mail.org",
        "10minutemail.com",
        "throwaway.email",
        "yopmail.com",
        "trashmail.com",
        "sharklasers.com",
        "dispostable.com",
    }
)

_MITRE_TECHNIQUES: tuple[dict[str, Any], ...] = (
    {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries use brute force techniques to gain access to accounts when passwords are unknown or password hashes are obtained.",
        "keywords": ("brute force", "password spraying", "credential stuffing", "failed login", "ssh brute"),
    },
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Adversaries abuse command and script interpreters to execute commands, scripts, or binaries.",
        "keywords": ("command", "script", "shell", "bash", "cmd", "interpreter", "cli"),
    },
    {
        "id": "T1059.001",
        "name": "PowerShell",
        "tactic": "Execution",
        "description": "Adversaries abuse PowerShell commands and scripts for execution, download, and lateral movement.",
        "keywords": ("powershell", "pwsh", "encodedcommand", "iex", "invoke-expression", "ps1"),
    },
    {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Adversaries communicate using OSI application layer protocols to avoid detection and blend in with existing traffic.",
        "keywords": ("c2", "command and control", "beaconing", "http c2", "dns tunneling", "application layer"),
    },
    {
        "id": "T1566",
        "name": "Phishing",
        "tactic": "Initial Access",
        "description": "Adversaries send phishing messages to gain access to victim systems via malicious attachments or links.",
        "keywords": ("phishing", "spearphishing", "malicious email", "lure", "attachment", "spoofed sender"),
    },
    {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Defense Evasion / Persistence / Privilege Escalation / Initial Access",
        "description": "Adversaries obtain and abuse credentials of existing accounts to gain access and maintain persistence.",
        "keywords": ("valid account", "compromised credentials", "stolen creds", "anomalous login", "impossible travel"),
    },
    {
        "id": "T1003",
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "description": "Adversaries attempt to dump credentials from the OS such as LSASS memory, SAM, or NTDS.dit.",
        "keywords": ("credential dump", "lsass", "mimikatz", "sam", "ntds", "procdump", "shadow"),
    },
    {
        "id": "T1053",
        "name": "Scheduled Task/Job",
        "tactic": "Execution / Persistence / Privilege Escalation",
        "description": "Adversaries abuse task scheduling functionality to facilitate initial or recurring execution of malicious code.",
        "keywords": ("scheduled task", "schtasks", "cron", "crontab", "at job", "timer"),
    },
    {
        "id": "T1547",
        "name": "Boot or Logon Autostart Execution",
        "tactic": "Persistence / Privilege Escalation",
        "description": "Adversaries configure system settings to automatically execute a program during system boot or logon.",
        "keywords": ("autostart", "run key", "registry run", "startup folder", "persistence", "boot"),
    },
    {
        "id": "T1021",
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "description": "Adversaries use valid accounts to log into a service specifically designed to accept remote connections such as RDP, SSH, or SMB.",
        "keywords": ("lateral movement", "rdp", "ssh", "smb", "winrm", "psexec", "remote service"),
    },
    {
        "id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": "Adversaries steal data by exfiltrating it over an existing command and control channel.",
        "keywords": ("exfiltration", "data theft", "c2 exfil", "upload", "outbound transfer"),
    },
    {
        "id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "description": "Adversaries encrypt data on target systems or large numbers of systems in a network to interrupt availability.",
        "keywords": ("ransomware", "encryption", "encrypted files", "ransom note", "impact"),
    },
    {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence / Privilege Escalation",
        "description": "Adversaries manipulate accounts to maintain or elevate access, such as adding roles, SSH keys, or credentials.",
        "keywords": ("account manipulation", "role assignment", "admin group", "ssh authorized_keys", "mfa bypass"),
    },
    {
        "id": "T1550",
        "name": "Use Alternate Authentication Material",
        "tactic": "Defense Evasion / Lateral Movement",
        "description": "Adversaries use alternate authentication material such as password hashes, Kerberos tickets, or tokens.",
        "keywords": ("pass the hash", "pass the ticket", "kerberoast", "golden ticket", "token theft", "oauth token"),
    },
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "description": "Adversaries take advantage of a weakness in an Internet-facing host or program using software, data, or commands.",
        "keywords": ("exploit", "rce", "sqli", "sql injection", "ssrf", "cve", "public-facing", "web shell"),
    },
    {
        "id": "T1082",
        "name": "System Information Discovery",
        "tactic": "Discovery",
        "description": "Adversaries attempt to get detailed information about the operating system and hardware.",
        "keywords": ("discovery", "systeminfo", "uname", "whoami", "recon", "host enumeration"),
    },
    {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Adversaries attempt to get a listing of services running on remote hosts and local network infrastructure.",
        "keywords": ("port scan", "nmap", "network scan", "service discovery", "syn scan"),
    },
    {
        "id": "T1055",
        "name": "Process Injection",
        "tactic": "Defense Evasion / Privilege Escalation",
        "description": "Adversaries inject code into processes in order to evade process-based defenses and possibly elevate privileges.",
        "keywords": ("process injection", "dll injection", "hollowing", "reflective", "createremotethread"),
    },
    {
        "id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Adversaries transfer tools or other files from an external system into a compromised environment.",
        "keywords": ("curl", "wget", "certutil", "bitsadmin", "download", "payload transfer", "dropper"),
    },
    {
        "id": "T1027",
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "description": "Adversaries attempt to make an executable or file difficult to discover or analyze by encrypting, encoding, or obfuscating its contents.",
        "keywords": ("obfuscated", "base64", "encoded", "packed", "xor", "evasion"),
    },
    {
        "id": "T1562",
        "name": "Impair Defenses",
        "tactic": "Defense Evasion",
        "description": "Adversaries maliciously modify components of a victim environment to hinder or disable defensive mechanisms.",
        "keywords": ("disable defender", "disable firewall", "tamper", "kill av", "clear logs", "impair defense"),
    },
)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _detect_otx_type(ioc_value: str) -> str:
    stripped = ioc_value.strip()
    if _is_ip(stripped):
        return "IPv6" if ":" in stripped else "IPv4"
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", stripped):
        return "file"
    if stripped.startswith(("http://", "https://")):
        return "url"
    return "domain"


class ThreatIntelExtrasService:
    """Additional threat intelligence lookups covering Issue #40 capabilities.

    All methods are never-raising and return ``{"source": ..., "error": ...}`` on error.
    """

    RDAP_BASE = "https://rdap.org"
    CRTSH_BASE = "https://crt.sh"
    NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    CISA_KEV_URL = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    VT_BASE = "https://www.virustotal.com/api/v3"
    OTX_BASE = "https://otx.alienvault.com/api/v1"
    HIBP_BASE = "https://haveibeenpwned.com/api/v3"
    KEV_CACHE_TTL_SECONDS = 3600

    def __init__(
        self,
        settings: Settings,
        cache: RedisCache | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self.cache = cache
        self.client = client if client is not None else httpx.AsyncClient(timeout=20)
        self._owns_client = client is None
        self._kev_cache: dict[str, Any] | None = None
        self._kev_cache_expires_at: float = 0.0

    async def close(self) -> None:
        if self._owns_client:
            await self.client.aclose()

    async def _cache_get(self, key: str) -> dict[str, Any] | None:
        if self.cache is None or self.cache.client is None:
            return None
        return await self.cache.get(key)

    async def _cache_set(self, key: str, value: dict[str, Any]) -> None:
        if self.cache is None or self.cache.client is None:
            return
        await self.cache.set(key, value)

    async def _http_request(
        self,
        source: str,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
    ) -> tuple[Any | None, dict[str, Any] | None]:
        """Execute an HTTP request and return ``(json_payload, None)`` or ``(None, error_dict)``."""
        log = structlog.get_logger().bind(source=source, url=url, method=method)
        try:
            response = await self.client.request(
                method,
                url,
                headers=headers,
                params=params,
                data=data,
            )
            response.raise_for_status()
        except httpx.HTTPStatusError as e:
            error = status_error(e.response.status_code)
            log.warning("TI HTTP error", status=e.response.status_code, error=error)
            return None, {"source": source, "error": error, "status_code": e.response.status_code}
        except httpx.TimeoutException:
            log.warning("TI request timed out")
            return None, {"source": source, "error": "timeout"}
        except httpx.RequestError as e:
            log.warning("TI network error", error=str(e))
            return None, {"source": source, "error": "network"}

        try:
            return response.json(), None
        except ValueError:
            log.warning("TI invalid JSON response")
            return None, {"source": source, "error": "parse_error"}

    async def lookup_whois(self, domain_or_ip: str) -> dict[str, Any]:
        """Query RDAP for domain or IP registration metadata."""
        source = "rdap"
        target = domain_or_ip.strip()
        if not target:
            return {"source": source, "error": "invalid_input"}

        cache_key = f"ti:rdap:{target.lower()}"
        cached = await self._cache_get(cache_key)
        if cached is not None:
            return cached

        kind = "ip" if _is_ip(target) else "domain"
        url = f"{self.RDAP_BASE}/{kind}/{target}"
        payload, err = await self._http_request(source, "GET", url)
        if err is not None:
            return err
        if not isinstance(payload, dict):
            return {"source": source, "error": "parse_error"}

        events = {
            ev.get("eventAction"): ev.get("eventDate")
            for ev in (payload.get("events") or [])
            if isinstance(ev, dict) and ev.get("eventAction")
        }
        nameservers = [
            ns.get("ldhName")
            for ns in (payload.get("nameservers") or [])
            if isinstance(ns, dict) and ns.get("ldhName")
        ]
        result: dict[str, Any] = {
            "source": source,
            "query": target,
            "type": kind,
            "handle": payload.get("handle"),
            "name": payload.get("ldhName") or payload.get("name"),
            "country": payload.get("country"),
            "status": payload.get("status") or [],
            "events": events,
            "nameservers": nameservers,
        }
        await self._cache_set(cache_key, result)
        return result

    async def get_ssl_certificate_info(self, domain_or_ip: str) -> dict[str, Any]:
        """Query crt.sh certificate transparency logs for a domain or IP."""
        source = "crtsh"
        target = domain_or_ip.strip().lower()
        if not target:
            return {"source": source, "error": "invalid_input"}

        cache_key = f"ti:crtsh:{target}"
        cached = await self._cache_get(cache_key)
        if cached is not None:
            return cached

        payload, err = await self._http_request(
            source,
            "GET",
            f"{self.CRTSH_BASE}/",
            params={"q": target, "output": "json"},
        )
        if err is not None:
            return err
        if not isinstance(payload, list):
            return {"source": source, "error": "parse_error"}

        seen: set[str] = set()
        certificates: list[dict[str, Any]] = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            serial = str(item.get("serial_number") or item.get("id") or "")
            common_name = str(item.get("common_name") or "")
            dedup_key = serial or f"{common_name}:{item.get('not_before')}"
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            certificates.append(
                {
                    "id": item.get("id"),
                    "common_name": common_name,
                    "name_value": item.get("name_value"),
                    "issuer_name": item.get("issuer_name"),
                    "not_before": item.get("not_before"),
                    "not_after": item.get("not_after"),
                    "serial_number": item.get("serial_number"),
                }
            )
            if len(certificates) >= 20:
                break

        result: dict[str, Any] = {
            "source": source,
            "query": target,
            "count": len(certificates),
            "certificates": certificates,
        }
        await self._cache_set(cache_key, result)
        return result

    async def lookup_cve(self, cve_id: str) -> dict[str, Any]:
        """Query NVD API v2 for CVE details, CVSS score, and references."""
        source = "nvd"
        normalized = cve_id.strip().upper()
        if not _CVE_RE.match(normalized):
            return {"source": source, "error": "invalid_cve_id", "cve_id": cve_id}

        cache_key = f"ti:nvd:{normalized}"
        cached = await self._cache_get(cache_key)
        if cached is not None:
            return cached

        headers: dict[str, str] = {}
        if self.settings.nvd_api_key:
            headers["apiKey"] = self.settings.nvd_api_key

        payload, err = await self._http_request(
            source,
            "GET",
            self.NVD_BASE,
            headers=headers or None,
            params={"cveId": normalized},
        )
        if err is not None:
            return err
        if not isinstance(payload, dict):
            return {"source": source, "error": "parse_error"}

        vulnerabilities = payload.get("vulnerabilities") or []
        if not vulnerabilities:
            return {"source": source, "error": "not_found", "cve_id": normalized}

        cve = vulnerabilities[0].get("cve") or {}
        descriptions = cve.get("descriptions") or []
        description = next(
            (d.get("value") for d in descriptions if isinstance(d, dict) and d.get("lang") == "en"),
            descriptions[0].get("value") if descriptions and isinstance(descriptions[0], dict) else None,
        )

        metrics = cve.get("metrics") or {}
        cvss_score: float | None = None
        cvss_severity: str | None = None
        cvss_vector: str | None = None
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            entries = metrics.get(metric_key) or []
            if entries and isinstance(entries[0], dict):
                cvss_data = entries[0].get("cvssData") or {}
                cvss_score = cvss_data.get("baseScore")
                cvss_severity = cvss_data.get("baseSeverity") or entries[0].get("baseSeverity")
                cvss_vector = cvss_data.get("vectorString")
                break

        references = [
            ref.get("url")
            for ref in (cve.get("references") or [])[:10]
            if isinstance(ref, dict) and ref.get("url")
        ]

        result: dict[str, Any] = {
            "source": source,
            "cve_id": cve.get("id", normalized),
            "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "vuln_status": cve.get("vulnStatus"),
            "description": description,
            "cvss_score": cvss_score,
            "cvss_severity": cvss_severity,
            "cvss_vector": cvss_vector,
            "references": references,
        }
        await self._cache_set(cache_key, result)
        return result

    async def check_cisa_kev(self, cve_id: str) -> dict[str, Any]:
        """Check whether a CVE appears in the CISA Known Exploited Vulnerabilities catalog."""
        source = "cisa_kev"
        normalized = cve_id.strip().upper()
        if not _CVE_RE.match(normalized):
            return {"source": source, "error": "invalid_cve_id", "cve_id": cve_id}

        now = time.monotonic()
        if self._kev_cache is None or now >= self._kev_cache_expires_at:
            payload, err = await self._http_request(source, "GET", self.CISA_KEV_URL)
            if err is not None:
                return err
            if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
                return {"source": source, "error": "parse_error"}
            self._kev_cache = payload
            self._kev_cache_expires_at = now + self.KEV_CACHE_TTL_SECONDS

        vulnerabilities: list[dict[str, Any]] = self._kev_cache.get("vulnerabilities", [])
        match = next(
            (v for v in vulnerabilities if isinstance(v, dict) and str(v.get("cveID", "")).upper() == normalized),
            None,
        )
        return {
            "source": source,
            "cve_id": normalized,
            "in_kev": match is not None,
            "catalog_version": self._kev_cache.get("catalogVersion"),
            "entry": match,
        }

    def map_to_mitre_attack(self, technique_id_or_behavior: str) -> dict[str, Any]:
        """Map a technique ID or behavior description to curated MITRE ATT&CK techniques."""
        source = "mitre_attack"
        query = technique_id_or_behavior.strip()
        if not query:
            return {"source": source, "query": query, "count": 0, "matches": []}

        lowered = query.lower()
        upper = query.upper()
        matches: list[dict[str, Any]] = []

        for tech in _MITRE_TECHNIQUES:
            tech_id = tech["id"]
            if upper == tech_id or tech_id.startswith(upper + "."):
                matches.append({k: v for k, v in tech.items() if k != "keywords"})
                continue
            if (
                lowered in tech["name"].lower()
                or lowered in tech["tactic"].lower()
                or any(kw in lowered or lowered in kw for kw in tech["keywords"])
            ):
                matches.append({k: v for k, v in tech.items() if k != "keywords"})

        return {
            "source": source,
            "query": query,
            "count": len(matches),
            "matches": matches,
        }

    def _vt_headers(self) -> dict[str, str] | None:
        if not self.settings.virustotal_api_key:
            return None
        return {"x-apikey": self.settings.virustotal_api_key}

    async def get_passive_dns(self, domain_or_ip: str) -> dict[str, Any]:
        """Retrieve passive DNS resolutions from VirusTotal v3."""
        source = "virustotal_passive_dns"
        headers = self._vt_headers()
        if headers is None:
            return {"source": source, "error": "api_key_not_configured"}

        target = domain_or_ip.strip()
        if not target:
            return {"source": source, "error": "invalid_input"}

        kind = "ip_addresses" if _is_ip(target) else "domains"
        url = f"{self.VT_BASE}/{kind}/{target}/resolutions"
        payload, err = await self._http_request(source, "GET", url, headers=headers)
        if err is not None:
            return err
        if not isinstance(payload, dict):
            return {"source": source, "error": "parse_error"}

        resolutions: list[dict[str, Any]] = []
        for entry in (payload.get("data") or [])[:50]:
            if not isinstance(entry, dict):
                continue
            attrs = entry.get("attributes") or {}
            resolutions.append(
                {
                    "ip_address": attrs.get("ip_address"),
                    "host_name": attrs.get("host_name"),
                    "date": attrs.get("date"),
                    "resolver": attrs.get("resolver"),
                }
            )
        return {
            "source": source,
            "query": target,
            "count": len(resolutions),
            "resolutions": resolutions,
        }

    async def submit_url_to_sandbox(self, url: str) -> dict[str, Any]:
        """Submit a URL to VirusTotal for scanning/analysis."""
        source = "virustotal_sandbox"
        headers = self._vt_headers()
        if headers is None:
            return {"source": source, "error": "api_key_not_configured"}

        payload, err = await self._http_request(
            source,
            "POST",
            f"{self.VT_BASE}/urls",
            headers=headers,
            data={"url": url},
        )
        if err is not None:
            return err
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            return {"source": source, "error": "parse_error"}

        data = payload["data"]
        return {
            "source": source,
            "url": url,
            "analysis_id": data.get("id"),
            "type": data.get("type"),
        }

    async def submit_file_to_sandbox(self, file_id_or_hash: str) -> dict[str, Any]:
        """Request a VirusTotal rescan for an existing file hash."""
        source = "virustotal_sandbox"
        headers = self._vt_headers()
        if headers is None:
            return {"source": source, "error": "api_key_not_configured"}

        payload, err = await self._http_request(
            source,
            "POST",
            f"{self.VT_BASE}/files/{file_id_or_hash.strip()}/analyse",
            headers=headers,
        )
        if err is not None:
            return err
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            return {"source": source, "error": "parse_error"}

        data = payload["data"]
        return {
            "source": source,
            "file_hash": file_id_or_hash.strip(),
            "analysis_id": data.get("id"),
            "type": data.get("type"),
        }

    async def get_sandbox_report(self, analysis_id: str) -> dict[str, Any]:
        """Fetch a VirusTotal analysis report by analysis ID."""
        source = "virustotal_sandbox"
        headers = self._vt_headers()
        if headers is None:
            return {"source": source, "error": "api_key_not_configured"}

        payload, err = await self._http_request(
            source,
            "GET",
            f"{self.VT_BASE}/analyses/{analysis_id.strip()}",
            headers=headers,
        )
        if err is not None:
            return err
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            return {"source": source, "error": "parse_error"}

        attrs = payload["data"].get("attributes") or {}
        return {
            "source": source,
            "analysis_id": analysis_id.strip(),
            "status": attrs.get("status"),
            "stats": attrs.get("stats") or {},
            "date": attrs.get("date"),
        }

    async def search_threat_feeds(self, ioc_value: str) -> dict[str, Any]:
        """Query AlienVault OTX threat feeds for an IOC when configured."""
        source = "threat_feeds"
        if not self.settings.otx_api_key:
            return {"source": source, "error": "api_key_not_configured"}

        ioc = ioc_value.strip()
        if not ioc:
            return {"source": source, "error": "invalid_input"}

        ioc_type = _detect_otx_type(ioc)
        url = f"{self.OTX_BASE}/indicators/{ioc_type}/{ioc}/general"
        payload, err = await self._http_request(
            source,
            "GET",
            url,
            headers={"X-OTX-API-KEY": self.settings.otx_api_key},
        )
        if err is not None:
            return err
        if not isinstance(payload, dict):
            return {"source": source, "error": "parse_error"}

        pulse_info = payload.get("pulse_info") or {}
        pulses = [
            {
                "id": p.get("id"),
                "name": p.get("name"),
                "tags": p.get("tags") or [],
                "created": p.get("created"),
            }
            for p in (pulse_info.get("pulses") or [])[:15]
            if isinstance(p, dict)
        ]
        return {
            "source": source,
            "provider": "otx",
            "ioc": ioc,
            "ioc_type": ioc_type,
            "pulse_count": pulse_info.get("count", len(pulses)),
            "pulses": pulses,
            "reputation": payload.get("reputation"),
        }

    async def check_credential_leaks(self, email_or_domain: str) -> dict[str, Any]:
        """Query Have I Been Pwned for breaches affecting an email or domain."""
        source = "hibp"
        if not self.settings.hibp_api_key:
            return {"source": source, "error": "api_key_not_configured"}

        target = email_or_domain.strip()
        if not target:
            return {"source": source, "error": "invalid_input"}

        headers = {
            "hibp-api-key": self.settings.hibp_api_key,
            "user-agent": "siphai-core",
        }
        if "@" in target:
            url = f"{self.HIBP_BASE}/breachedaccount/{target}"
            params: dict[str, Any] | None = {"truncateResponse": "false"}
        else:
            url = f"{self.HIBP_BASE}/breaches"
            params = {"domain": target}

        payload, err = await self._http_request(source, "GET", url, headers=headers, params=params)
        if err is not None:
            if err.get("status_code") == 404:
                return {"source": source, "query": target, "breached": False, "count": 0, "breaches": []}
            return err
        if not isinstance(payload, list):
            return {"source": source, "error": "parse_error"}

        breaches = [
            {
                "name": b.get("Name"),
                "domain": b.get("Domain"),
                "breach_date": b.get("BreachDate"),
                "pwn_count": b.get("PwnCount"),
                "data_classes": b.get("DataClasses") or [],
            }
            for b in payload
            if isinstance(b, dict)
        ]
        return {
            "source": source,
            "query": target,
            "breached": len(breaches) > 0,
            "count": len(breaches),
            "breaches": breaches,
        }

    async def enrich_email_sender(
        self,
        email_address: str,
        *,
        include_whois: bool = True,
        include_vt: bool = False,
    ) -> dict[str, Any]:
        """Validate and enrich an email sender address with domain intelligence."""
        source = "email_sender_enrichment"
        address = email_address.strip()
        match = _EMAIL_RE.match(address)
        if not match:
            return {
                "source": source,
                "email": address,
                "valid_format": False,
                "error": "invalid_email",
            }

        domain = match.group(1).lower()
        result: dict[str, Any] = {
            "source": source,
            "email": address,
            "domain": domain,
            "valid_format": True,
            "is_freemail": domain in _FREEMAIL_DOMAINS,
            "is_disposable": domain in _DISPOSABLE_DOMAINS,
        }

        if include_whois:
            result["whois"] = await self.lookup_whois(domain)

        if include_vt and self.settings.virustotal_api_key:
            vt_payload, vt_err = await self._http_request(
                "virustotal",
                "GET",
                f"{self.VT_BASE}/domains/{domain}",
                headers={"x-apikey": self.settings.virustotal_api_key},
            )
            if vt_err is not None:
                result["virustotal"] = vt_err
            elif isinstance(vt_payload, dict):
                attrs = (vt_payload.get("data") or {}).get("attributes") or {}
                result["virustotal"] = {
                    "last_analysis_stats": attrs.get("last_analysis_stats"),
                    "reputation": attrs.get("reputation"),
                    "registrar": attrs.get("registrar"),
                    "creation_date": attrs.get("creation_date"),
                }

        return result
