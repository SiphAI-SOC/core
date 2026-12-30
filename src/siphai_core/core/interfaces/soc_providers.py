"""Abstract provider interfaces for core SOC platform integrations (Issue #41)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class EDRProvider(ABC):
    """Endpoint Detection and Response provider contract."""

    @abstractmethod
    async def get_host_details(self, host_or_agent_id: str) -> dict[str, Any]:
        """Return host metadata, OS details, IP addresses, and agent status."""
        ...

    @abstractmethod
    async def get_process_tree(self, host_id: str, pid_or_time_range: str) -> dict[str, Any]:
        """Return parent/child process lineage for a host and PID or time window."""
        ...

    @abstractmethod
    async def list_running_processes(self, host_id: str, limit: int = 100) -> dict[str, Any]:
        """List currently running or recently observed processes on a host."""
        ...

    @abstractmethod
    async def get_host_network_connections(self, host_id: str, limit: int = 100) -> dict[str, Any]:
        """List network connections associated with a host."""
        ...

    @abstractmethod
    async def get_file_metadata(self, host_id: str, path_or_hash: str) -> dict[str, Any]:
        """Return file metadata and hash information observed on a host."""
        ...

    @abstractmethod
    async def list_installed_software(self, host_id: str, limit: int = 100) -> dict[str, Any]:
        """List software packages installed on a host."""
        ...

    @abstractmethod
    async def kill_process(
        self,
        host_id: str,
        pid: int,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Terminate a process on a host (supports dry_run preview)."""
        ...

    @abstractmethod
    async def quarantine_file(
        self,
        host_id: str,
        path_or_hash: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Quarantine a file on a host (supports dry_run preview)."""
        ...

    @abstractmethod
    async def isolate_host(
        self,
        host_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Network-isolate a host (supports dry_run preview)."""
        ...

    @abstractmethod
    async def unisolate_host(
        self,
        host_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Restore network access for an isolated host (supports dry_run preview)."""
        ...


class IAMProvider(ABC):
    """Identity and Access Management provider contract."""

    @abstractmethod
    async def get_user_context(self, username_or_id: str) -> dict[str, Any]:
        """Return identity context and recent activity summary for a user."""
        ...

    @abstractmethod
    async def get_user_login_history(
        self,
        username_or_id: str,
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Return authentication history for a user."""
        ...

    @abstractmethod
    async def check_privilege_escalation_events(
        self,
        username_or_id: str,
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Search for privilege escalation or role change events for a user."""
        ...

    @abstractmethod
    async def disable_user_account(
        self,
        username_or_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Disable a user account (supports dry_run preview)."""
        ...

    @abstractmethod
    async def revoke_user_sessions(
        self,
        username_or_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Revoke active sessions for a user (supports dry_run preview)."""
        ...

    @abstractmethod
    async def force_password_reset(
        self,
        username_or_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Force a password reset on next sign-in (supports dry_run preview)."""
        ...

    @abstractmethod
    async def reset_user_mfa(
        self,
        username_or_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Reset MFA enrollment for a user (supports dry_run preview)."""
        ...


class NetworkProvider(ABC):
    """Network / Perimeter security provider contract."""

    @abstractmethod
    async def get_network_flows(
        self,
        src_ip: str | None = None,
        dst_ip: str | None = None,
        port: int | None = None,
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Query network flow / firewall connection logs."""
        ...

    @abstractmethod
    async def get_waf_events(
        self,
        source_ip: str | None = None,
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Query web application firewall / HTTP events."""
        ...

    @abstractmethod
    async def get_vpn_logs(
        self,
        username_or_ip: str | None = None,
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Query VPN session logs."""
        ...

    @abstractmethod
    async def check_allowlist_or_blocklist(self, value: str) -> dict[str, Any]:
        """Check whether an IP, domain, URL, or hash is on a watchlist/blocklist/allowlist."""
        ...

    @abstractmethod
    async def block_ip(
        self,
        ip: str,
        reason: str,
        *,
        expiration: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Block an IP address at the perimeter (supports dry_run preview)."""
        ...

    @abstractmethod
    async def block_domain_or_url(
        self,
        domain_or_url: str,
        reason: str,
        *,
        expiration: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Block a domain or URL (supports dry_run preview)."""
        ...

    @abstractmethod
    async def block_hash_globally(
        self,
        file_hash: str,
        reason: str,
        *,
        expiration: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Globally block execution of a file hash (supports dry_run preview)."""
        ...


class EmailProvider(ABC):
    """Email / Phishing security provider contract."""

    @abstractmethod
    async def search_emails(self, query: str, time_range: str = "7d", limit: int = 50) -> dict[str, Any]:
        """Search emails matching a query."""
        ...

    @abstractmethod
    async def get_email_headers(self, message_id: str) -> dict[str, Any]:
        """Return parsed email headers including SPF/DKIM/DMARC results."""
        ...

    @abstractmethod
    async def quarantine_email(
        self,
        message_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Quarantine a suspicious email message (supports dry_run preview)."""
        ...


class CloudProvider(ABC):
    """Cloud security & audit provider contract."""

    @abstractmethod
    async def get_cloud_audit_events(
        self,
        principal: str | None = None,
        service: str | None = None,
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Retrieve cloud audit trail events."""
        ...

    @abstractmethod
    async def get_resource_exposure(self, resource_id: str) -> dict[str, Any]:
        """Check whether a cloud resource is publicly exposed."""
        ...


class CMDBProvider(ABC):
    """Asset inventory / CMDB provider contract."""

    @abstractmethod
    async def get_asset_info(self, hostname_or_ip: str) -> dict[str, Any]:
        """Return asset ownership, criticality, environment, and tags."""
        ...

    @abstractmethod
    async def search_assets(self, query: str, limit: int = 50) -> dict[str, Any]:
        """Search CMDB assets."""
        ...


class DetectionProvider(ABC):
    """Detection engineering, watchlist, and suppression workflow contract."""

    @abstractmethod
    async def add_ioc_to_watchlist(
        self,
        ioc_type: str,
        value: str,
        expiration: str | None,
        reason: str,
        author: str,
    ) -> dict[str, Any]:
        """Add an IOC to the active watchlist index."""
        ...

    @abstractmethod
    async def propose_suppression_rule(
        self,
        rule_id: str,
        condition: str,
        justification: str,
        author: str,
    ) -> dict[str, Any]:
        """Record a suppression/tuning proposal for a detection rule."""
        ...

    @abstractmethod
    async def get_rule_false_positive_rate(self, rule_id: str, days: int = 30) -> dict[str, Any]:
        """Compute false-positive / closed ratio for a detection rule."""
        ...
