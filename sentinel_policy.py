#!/usr/bin/env python3
"""Safety and scope controls for the terminal bug bounty assistant.

This module intentionally keeps active behavior bounded:
- explicit authorization confirmation
- host scope enforcement
- optional private network blocking
- per-host request limits and throttling
- checkpoints before each autonomous stage
"""

from __future__ import annotations

import ipaddress
import socket
import sys
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence
from urllib.parse import urlparse


class SentinelViolation(RuntimeError):
    """Raised when an operation would leave the configured safe scope."""


def normalize_domain(value: str) -> str:
    """Return a normalized hostname from a domain or URL-like string."""
    value = value.strip()
    if not value:
        raise ValueError("target domain is required")
    parsed = urlparse(value if "://" in value else "https://" + value)
    host = parsed.hostname or value
    host = host.strip(".").lower()
    if "/" in host or " " in host:
        raise ValueError("target must be a domain name or URL")
    return host


def normalize_scope_host(value: str) -> str:
    """Normalize a policy asset into a comparable host pattern."""
    value = value.strip()
    if not value:
        raise ValueError("scope host is required")
    if "://" in value:
        parsed = urlparse(value)
        value = parsed.hostname or value
    value = value.strip().strip(".").lower()
    value = value.split("/", 1)[0]
    if value.startswith("*."):
        value = value[2:]
    if value.startswith("."):
        value = value[1:]
    if "/" in value and not _looks_like_ip_network(value):
        value = value.split("/", 1)[0]
    if " " in value:
        raise ValueError("scope host must not contain spaces")
    return value


def is_subdomain(host: str, root: str) -> bool:
    host = host.strip(".").lower()
    root = root.strip(".").lower()
    return host == root or host.endswith("." + root)


def _looks_like_ip_network(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _split_scope_assets(values: Iterable[str]) -> tuple[List[str], List[ipaddress._BaseNetwork]]:
    hosts: List[str] = []
    networks: List[ipaddress._BaseNetwork] = []
    for raw in values:
        value = str(raw).strip()
        if not value:
            continue
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
            continue
        except ValueError:
            pass
        try:
            hosts.append(normalize_scope_host(value))
        except ValueError:
            continue
    return sorted(set(hosts)), sorted(set(networks), key=str)


def _safe_input(prompt: str) -> str:
    try:
        return input(prompt)
    except EOFError:
        return ""


@dataclass
class Scope:
    root_domain: str
    allowed_hosts: Iterable[str] = field(default_factory=list)
    denied_hosts: Iterable[str] = field(default_factory=list)
    allowed_ip_ranges: Iterable[str] = field(default_factory=list)
    denied_ip_ranges: Iterable[str] = field(default_factory=list)
    prohibited_testing: Iterable[str] = field(default_factory=list)
    source_path: Optional[str] = None
    allow_private_networks: bool = False

    def __post_init__(self) -> None:
        self.root_domain = normalize_scope_host(self.root_domain)
        allowed_hosts, allowed_networks = _split_scope_assets(self.allowed_hosts)
        denied_hosts, denied_networks = _split_scope_assets(self.denied_hosts)
        extra_allowed_hosts, extra_allowed_networks = _split_scope_assets(self.allowed_ip_ranges)
        extra_denied_hosts, extra_denied_networks = _split_scope_assets(self.denied_ip_ranges)

        self.allowed_hosts = set(allowed_hosts + extra_allowed_hosts)
        self.denied_hosts = set(denied_hosts + extra_denied_hosts)
        self.allowed_ip_ranges = list(allowed_networks + extra_allowed_networks)
        self.denied_ip_ranges = list(denied_networks + extra_denied_networks)
        self.prohibited_testing = [str(item).strip() for item in self.prohibited_testing if str(item).strip()]

    @classmethod
    def from_policy_assets(
        cls,
        root_domain: str,
        in_scope: Sequence[str],
        out_of_scope: Sequence[str],
        prohibited_testing: Sequence[str],
        allow_private_networks: bool = False,
        source_path: Optional[str] = None,
    ) -> "Scope":
        return cls(
            root_domain=root_domain,
            allowed_hosts=in_scope,
            denied_hosts=out_of_scope,
            prohibited_testing=prohibited_testing,
            allow_private_networks=allow_private_networks,
            source_path=source_path,
        )

    def host_allowed(self, host: str) -> bool:
        host = normalize_scope_host(host)
        if self._host_matches(host, self.denied_hosts) or self._ip_matches(host, self.denied_ip_ranges):
            return False
        if self.allowed_hosts or self.allowed_ip_ranges:
            return self._host_matches(host, self.allowed_hosts) or self._ip_matches(host, self.allowed_ip_ranges)
        return is_subdomain(host, self.root_domain)

    def _host_matches(self, host: str, candidates: Iterable[str]) -> bool:
        return any(is_subdomain(host, candidate) for candidate in candidates)

    def _ip_matches(self, host: str, networks: Iterable[ipaddress._BaseNetwork]) -> bool:
        if not networks:
            return False
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(ip in network for network in networks)


@dataclass
class RequestBudget:
    max_requests_per_host: int = 40
    delay_seconds: float = 0.75
    timeout_seconds: float = 8.0
    user_agent: str = "ai-bounty-assistant/0.1 authorized-testing"


class SentinelPolicy:
    """Runtime policy gate for all target-touching operations."""

    def __init__(
        self,
        scope: Scope,
        budget: Optional[RequestBudget] = None,
        assume_yes: bool = False,
        autopilot: bool = False,
    ) -> None:
        self.scope = scope
        self.budget = budget or RequestBudget()
        self.assume_yes = assume_yes
        self.autopilot = autopilot
        self._counts: Dict[str, int] = {}
        self._last_request_at: Dict[str, float] = {}

    def require_authorization(self) -> None:
        if self.assume_yes:
            return
        print("")
        print("Authorization checkpoint")
        print("Only continue if you own this target or have explicit written permission.")
        print("Target scope root: %s" % self.scope.root_domain)
        answer = _safe_input("Type I AM AUTHORIZED to continue: ").strip()
        if answer != "I AM AUTHORIZED":
            raise SentinelViolation("authorization was not confirmed")

    def checkpoint(self, stage_name: str, details: str) -> None:
        """Pause before an autonomous stage unless --yes was supplied."""
        print("")
        print("Checkpoint: %s" % stage_name)
        print(details)
        if self.assume_yes:
            print("Continuing because --yes was supplied.")
            return
        answer = _safe_input("Continue? [y/N] ").strip().lower()
        if answer not in {"y", "yes"}:
            raise SentinelViolation("checkpoint declined: %s" % stage_name)

    def assert_host_allowed(self, host: str) -> None:
        host = normalize_domain(host)
        if not self.scope.host_allowed(host):
            raise SentinelViolation("host outside configured scope: %s" % host)
        if not self.scope.allow_private_networks and self._resolves_private(host):
            raise SentinelViolation(
                "host resolves to a private/reserved address; rerun with --allow-private "
                "only for explicitly authorized internal scopes: %s" % host
            )

    def assert_url_allowed(self, url: str) -> str:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            raise SentinelViolation("unsupported URL scheme: %s" % parsed.scheme)
        if not parsed.hostname:
            raise SentinelViolation("URL has no hostname: %s" % url)
        self.assert_host_allowed(parsed.hostname)
        return parsed.hostname.lower()

    def before_request(self, url: str) -> None:
        host = self.assert_url_allowed(url)
        count = self._counts.get(host, 0)
        if count >= self.budget.max_requests_per_host:
            raise SentinelViolation("request budget exhausted for host: %s" % host)

        last = self._last_request_at.get(host)
        if last is not None:
            elapsed = time.monotonic() - last
            wait = self.budget.delay_seconds - elapsed
            if wait > 0:
                time.sleep(wait)

        self._counts[host] = count + 1
        self._last_request_at[host] = time.monotonic()

    def remaining_budget(self, host: str) -> int:
        host = normalize_domain(host)
        return max(0, self.budget.max_requests_per_host - self._counts.get(host, 0))

    def _resolves_private(self, host: str) -> bool:
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror:
            return False
        for info in infos:
            address = info[4][0]
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                continue
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return True
        return False


def exit_with_policy_error(exc: Exception) -> None:
    print("Policy stopped the run: %s" % exc, file=sys.stderr)
    raise SystemExit(2)
