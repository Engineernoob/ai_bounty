#!/usr/bin/env python3
"""AI-assisted terminal bug bounty workflow.

The tool is built for authorized bug bounty and internal security testing.
It performs passive-first recon, bounded low-impact checks, web3-oriented
static analysis, memory-backed technique recommendations, and Markdown report
generation.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html as html_lib
import html.parser
import json
import math
import os
import re
import shlex
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

from sentinel_policy import (
    RequestBudget,
    Scope,
    SentinelPolicy,
    SentinelViolation,
    exit_with_policy_error,
    normalize_domain,
)


DEFAULT_WORDLIST = (
    "www",
    "api",
    "app",
    "admin",
    "dev",
    "staging",
    "test",
    "beta",
    "portal",
    "dashboard",
    "auth",
    "login",
    "cdn",
    "assets",
    "static",
    "docs",
    "status",
    "support",
    "blog",
    "shop",
)

SAFE_EXPOSURE_PATHS = (
    "/.well-known/security.txt",
    "/robots.txt",
    "/sitemap.xml",
    "/.env",
    "/.git/config",
    "/backup.zip",
    "/config.json",
    "/package.json",
    "/composer.json",
    "/server-status",
)

CHAIN_HINTS = (
    "ethereum",
    "polygon",
    "arbitrum",
    "optimism",
    "base",
    "solana",
    "walletconnect",
    "metamask",
    "ethers.js",
    "web3.js",
    "wagmi",
    "viem",
)

ADDRESS_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
SCRIPT_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
DOMAIN_RE = re.compile(
    r"(?:\*\.)?(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?"
)
IP_RANGE_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
SEVERITY_ORDER = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
DEFAULT_SENTINEL_HOME = Path.home() / ".sentinel"


@dataclass
class ProgramPolicy:
    name: str
    platform: str
    policy_url: str
    raw_text: str
    in_scope: List[str] = field(default_factory=list)
    out_of_scope: List[str] = field(default_factory=list)
    vulnerability_classes: List[str] = field(default_factory=list)
    payout_ranges: List[str] = field(default_factory=list)
    prohibited_testing: List[str] = field(default_factory=list)
    root_targets: List[str] = field(default_factory=list)


@dataclass
class DuplicateMatch:
    confidence: float
    title: str
    url: str
    reason: str


@dataclass
class ProgramRunResult:
    state: "HuntState"
    policy: ProgramPolicy
    scope_path: Path
    plan_path: Path
    summary_report: Optional[Path]
    finding_reports: List[Path]


@dataclass
class LiveHost:
    host: str
    url: str
    status: int
    title: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    technologies: Set[str] = field(default_factory=set)
    body_sample: str = ""


@dataclass
class Finding:
    severity: str
    title: str
    asset: str
    evidence: str
    recommendation: str
    confidence: str = "medium"
    tags: List[str] = field(default_factory=list)
    reproduction: List[str] = field(default_factory=list)
    likely_duplicate: bool = False
    duplicate_match: Optional[Dict[str, object]] = None
    amplification: List[str] = field(default_factory=list)
    report_path: Optional[str] = None


@dataclass
class HuntState:
    target: str
    subdomains: Set[str] = field(default_factory=set)
    live_hosts: List[LiveHost] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: dt.datetime.utcnow().isoformat() + "Z")


class TitleParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.in_title = False
        self.title_chunks: List[str] = []

    def handle_starttag(self, tag: str, attrs: Sequence[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() == "title":
            self.in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_chunks.append(data.strip())

    @property
    def title(self) -> str:
        return " ".join(chunk for chunk in self.title_chunks if chunk).strip()


class FormParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: List[Dict[str, object]] = []
        self._current: Optional[Dict[str, object]] = None

    def handle_starttag(self, tag: str, attrs: Sequence[Tuple[str, Optional[str]]]) -> None:
        attr = {k.lower(): v or "" for k, v in attrs}
        if tag.lower() == "form":
            self._current = {
                "method": attr.get("method", "get").lower(),
                "action": attr.get("action", ""),
                "inputs": [],
            }
        elif self._current is not None and tag.lower() == "input":
            self._current["inputs"].append(
                {
                    "name": attr.get("name", ""),
                    "type": attr.get("type", "text").lower(),
                    "autocomplete": attr.get("autocomplete", ""),
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


class MemoryDB:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            create table if not exists hunts (
                id integer primary key autoincrement,
                target text not null,
                started_at text not null,
                ended_at text,
                mode text not null,
                summary text
            );

            create table if not exists observations (
                id integer primary key autoincrement,
                target text not null,
                technology text not null,
                technique text not null,
                outcome text not null,
                severity text,
                title text,
                created_at text not null
            );
            """
        )
        self.conn.commit()

    def start_hunt(self, target: str, mode: str) -> int:
        cur = self.conn.execute(
            "insert into hunts(target, started_at, mode) values (?, ?, ?)",
            (target, dt.datetime.utcnow().isoformat() + "Z", mode),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def finish_hunt(self, hunt_id: int, summary: str) -> None:
        self.conn.execute(
            "update hunts set ended_at = ?, summary = ? where id = ?",
            (dt.datetime.utcnow().isoformat() + "Z", summary, hunt_id),
        )
        self.conn.commit()

    def record_observation(
        self,
        target: str,
        technology: str,
        technique: str,
        outcome: str,
        severity: Optional[str] = None,
        title: Optional[str] = None,
    ) -> None:
        self.conn.execute(
            """
            insert into observations(
                target, technology, technique, outcome, severity, title, created_at
            ) values (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                target,
                technology.lower(),
                technique,
                outcome,
                severity,
                title,
                dt.datetime.utcnow().isoformat() + "Z",
            ),
        )
        self.conn.commit()

    def recommendations(self, technologies: Iterable[str]) -> List[str]:
        techs = [t.lower() for t in technologies if t]
        if not techs:
            return []
        placeholders = ",".join("?" for _ in techs)
        rows = self.conn.execute(
            """
            select technology, technique, count(*) as successes
            from observations
            where outcome = 'confirmed' and technology in (%s)
            group by technology, technique
            order by successes desc, max(created_at) desc
            limit 8
            """
            % placeholders,
            techs,
        ).fetchall()
        return [
            "%s: previously confirmed with %s (%s time%s)"
            % (
                row["technology"],
                row["technique"],
                row["successes"],
                "" if row["successes"] == 1 else "s",
            )
            for row in rows
        ]

    def summarize(self) -> str:
        rows = self.conn.execute(
            """
            select technology, technique, outcome, count(*) as total
            from observations
            group by technology, technique, outcome
            order by total desc, technology asc
            limit 20
            """
        ).fetchall()
        if not rows:
            return "No memory observations yet."
        lines = ["Memory observations:"]
        for row in rows:
            lines.append(
                "- %(technology)s / %(technique)s / %(outcome)s: %(total)s" % dict(row)
            )
        return "\n".join(lines)


class HttpClient:
    def __init__(self, policy: SentinelPolicy) -> None:
        self.policy = policy

    def fetch(
        self,
        url: str,
        method: str = "GET",
        data: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        max_bytes: int = 250000,
    ) -> Tuple[int, Dict[str, str], str]:
        self.policy.before_request(url)
        request_headers = {
            "User-Agent": self.policy.budget.user_agent,
            "Accept": "text/html,application/json,text/plain,*/*",
        }
        if headers:
            request_headers.update(headers)
        request = Request(url, method=method, data=data, headers=request_headers)
        context = ssl.create_default_context()
        try:
            with urlopen(
                request,
                timeout=self.policy.budget.timeout_seconds,
                context=context,
            ) as response:
                raw = response.read(max_bytes)
                charset = response.headers.get_content_charset() or "utf-8"
                text = raw.decode(charset, errors="replace")
                return response.status, dict(response.headers.items()), text
        except HTTPError as exc:
            raw = exc.read(max_bytes)
            charset = exc.headers.get_content_charset() or "utf-8"
            return exc.code, dict(exc.headers.items()), raw.decode(charset, errors="replace")
        except (URLError, TimeoutError, ssl.SSLError, socket.timeout):
            raise


class ReconEngine:
    def __init__(self, state: HuntState, policy: SentinelPolicy) -> None:
        self.state = state
        self.policy = policy
        self.http = HttpClient(policy)

    def run(self, wordlist: Sequence[str], max_hosts: int) -> None:
        print("[recon] Enumerating subdomains")
        self.state.subdomains.add(self.state.target)
        for host in getattr(self.policy.scope, "allowed_hosts", []):
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", str(host)):
                self.state.subdomains.add(str(host))
            elif "." in str(host):
                self.state.subdomains.add(str(host))
        self.state.subdomains.update(self._from_certificate_transparency())
        self.state.subdomains.update(self._from_dns_wordlist(wordlist))
        scoped = sorted(h for h in self.state.subdomains if self.policy.scope.host_allowed(h))
        self.state.subdomains = set(scoped[:max_hosts])
        print("[recon] Found %s scoped host candidate(s)" % len(self.state.subdomains))

        print("[recon] Probing live HTTP services")
        for host in sorted(self.state.subdomains):
            live = self._probe_host(host)
            if live:
                print("  live: %s [%s]" % (live.url, live.status))
                self.state.live_hosts.append(live)
        print("[recon] Live hosts: %s" % len(self.state.live_hosts))

    def _from_certificate_transparency(self) -> Set[str]:
        url = "https://crt.sh/?q=%%25.%s&output=json" % self.state.target
        request = Request(
            url,
            headers={
                "User-Agent": self.policy.budget.user_agent,
                "Accept": "application/json",
            },
        )
        hosts: Set[str] = set()
        try:
            with urlopen(request, timeout=self.policy.budget.timeout_seconds) as response:
                data = response.read(2000000).decode("utf-8", errors="replace")
            for row in json.loads(data):
                for name in str(row.get("name_value", "")).splitlines():
                    host = name.lower().strip("*. ")
                    if host and self.policy.scope.host_allowed(host):
                        hosts.add(host)
        except Exception as exc:
            self.state.notes.append("Certificate transparency lookup failed: %s" % exc)
        return hosts

    def _from_dns_wordlist(self, wordlist: Sequence[str]) -> Set[str]:
        hosts: Set[str] = set()
        for prefix in wordlist:
            host = ("%s.%s" % (prefix.strip().lower(), self.state.target)).strip(".")
            if not prefix or not self.policy.scope.host_allowed(host):
                continue
            try:
                socket.getaddrinfo(host, None)
            except socket.gaierror:
                continue
            hosts.add(host)
        return hosts

    def _probe_host(self, host: str) -> Optional[LiveHost]:
        for scheme in ("https", "http"):
            url = "%s://%s/" % (scheme, host)
            try:
                status, headers, body = self.http.fetch(url, max_bytes=180000)
            except Exception:
                continue
            title = extract_title(body)
            technologies = detect_technologies(headers, body)
            return LiveHost(
                host=host,
                url=url,
                status=status,
                title=title,
                headers=normalize_headers(headers),
                technologies=technologies,
                body_sample=body[:120000],
            )
        return None


class WebHunter:
    def __init__(self, state: HuntState, policy: SentinelPolicy, memory: MemoryDB) -> None:
        self.state = state
        self.policy = policy
        self.http = HttpClient(policy)
        self.memory = memory

    def run(self, active_validation: bool) -> None:
        print("[hunt:web] Running low-impact web checks")
        for host in self.state.live_hosts:
            self._headers(host)
            self._cookies(host)
            self._cors(host)
            self._exposures(host)
            self._forms(host)
            self._js_secrets(host)
            self._auth_surface(host)
            self._graphql(host, active_validation=active_validation)
            self._web3_dapp_surface(host)

    def _add(self, finding: Finding, technology: str, technique: str) -> None:
        self.state.findings.append(finding)
        outcome = "confirmed" if finding.confidence == "high" else "candidate"
        self.memory.record_observation(
            self.state.target,
            technology=technology,
            technique=technique,
            outcome=outcome,
            severity=finding.severity,
            title=finding.title,
        )

    def _headers(self, host: LiveHost) -> None:
        headers = host.headers
        missing = []
        expected = [
            "strict-transport-security",
            "content-security-policy",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "permissions-policy",
        ]
        for header in expected:
            if header not in headers:
                missing.append(header)
        if missing:
            severity = "Medium" if "content-security-policy" in missing else "Low"
            self._add(
                Finding(
                    severity=severity,
                    title="Missing browser security headers",
                    asset=host.url,
                    evidence="Missing: %s" % ", ".join(missing),
                    recommendation=(
                        "Set defense-in-depth headers appropriate for the application, "
                        "including CSP, HSTS on HTTPS-only hosts, nosniff, frame controls, "
                        "Referrer-Policy, and Permissions-Policy."
                    ),
                    confidence="medium",
                    tags=["web", "headers"],
                    reproduction=["Request %s and inspect response headers." % host.url],
                ),
                technology="web",
                technique="security-header-review",
            )

        server = headers.get("server", "")
        powered_by = headers.get("x-powered-by", "")
        if powered_by or re.search(r"/\d+(?:\.\d+)+", server):
            self._add(
                Finding(
                    severity="Low",
                    title="Technology/version disclosure in HTTP headers",
                    asset=host.url,
                    evidence="Server: %s; X-Powered-By: %s" % (server, powered_by),
                    recommendation=(
                        "Remove unnecessary product/version banners from edge and app "
                        "responses where possible."
                    ),
                    confidence="medium",
                    tags=["web", "information-disclosure"],
                    reproduction=["Request %s and review Server/X-Powered-By headers." % host.url],
                ),
                technology="web",
                technique="banner-review",
            )

    def _cookies(self, host: LiveHost) -> None:
        raw = host.headers.get("set-cookie")
        if not raw:
            return
        weak = []
        cookies = split_set_cookie(raw)
        for cookie in cookies:
            lowered = cookie.lower()
            name = cookie.split("=", 1)[0]
            missing = []
            if "secure" not in lowered and host.url.startswith("https://"):
                missing.append("Secure")
            if "httponly" not in lowered:
                missing.append("HttpOnly")
            if "samesite" not in lowered:
                missing.append("SameSite")
            if missing:
                weak.append("%s missing %s" % (name, "/".join(missing)))
        if weak:
            self._add(
                Finding(
                    severity="Medium",
                    title="Session cookies lack recommended security attributes",
                    asset=host.url,
                    evidence="; ".join(weak[:5]),
                    recommendation=(
                        "Set Secure, HttpOnly, and an appropriate SameSite value on "
                        "session-bearing cookies."
                    ),
                    confidence="medium",
                    tags=["web", "cookie"],
                    reproduction=["Request %s and inspect Set-Cookie attributes." % host.url],
                ),
                technology="web",
                technique="cookie-attribute-review",
            )

    def _cors(self, host: LiveHost) -> None:
        try:
            status, headers, _ = self.http.fetch(
                host.url,
                headers={"Origin": "https://attacker.invalid"},
                max_bytes=20000,
            )
        except Exception:
            return
        normalized = normalize_headers(headers)
        allow_origin = normalized.get("access-control-allow-origin", "")
        allow_creds = normalized.get("access-control-allow-credentials", "")
        if allow_origin == "https://attacker.invalid" and allow_creds.lower() == "true":
            self._add(
                Finding(
                    severity="High",
                    title="CORS reflects arbitrary origins with credentials enabled",
                    asset=host.url,
                    evidence=(
                        "Status %s reflected Origin and returned "
                        "Access-Control-Allow-Credentials: true" % status
                    ),
                    recommendation=(
                        "Replace dynamic origin reflection with an allowlist and avoid "
                        "credentialed cross-origin responses unless strictly required."
                    ),
                    confidence="high",
                    tags=["web", "cors"],
                    reproduction=[
                        "Send Origin: https://attacker.invalid to %s." % host.url,
                        "Confirm the response reflects that Origin and allows credentials.",
                    ],
                ),
                technology="web",
                technique="cors-origin-reflection",
            )

    def _exposures(self, host: LiveHost) -> None:
        for path in SAFE_EXPOSURE_PATHS:
            if self.policy.remaining_budget(host.host) <= 1:
                return
            url = urljoin(host.url, path)
            try:
                status, headers, body = self.http.fetch(url, max_bytes=120000)
            except Exception:
                continue
            if status not in {200, 206}:
                continue
            content_type = normalize_headers(headers).get("content-type", "")
            evidence = summarize_body(body)
            if path == "/.well-known/security.txt":
                self.state.notes.append("Security contact found at %s" % url)
                continue
            if path in {"/robots.txt", "/sitemap.xml", "/package.json", "/composer.json"}:
                if len(body.strip()) > 0:
                    self.state.notes.append("Interesting public file: %s" % url)
                continue
            if path == "/server-status" and ("server status" in body.lower() or "scoreboard" in body.lower()):
                self._add_exposure(host, url, "Apache server-status appears exposed", evidence)
            elif path == "/.git/config" and "[core]" in body:
                self._add_exposure(host, url, "Git configuration file appears exposed", evidence)
            elif path == "/.env" and re.search(r"(secret|token|password|api[_-]?key)=", body, re.I):
                self._add_exposure(host, url, "Environment file appears exposed", evidence)
            elif path in {"/backup.zip", "/config.json"} and ("text/html" not in content_type.lower()):
                self._add_exposure(host, url, "Potential sensitive file exposed", evidence)

    def _add_exposure(self, host: LiveHost, url: str, title: str, evidence: str) -> None:
        self._add(
            Finding(
                severity="High",
                title=title,
                asset=url,
                evidence=evidence,
                recommendation=(
                    "Remove the file from the web root, rotate any exposed secrets, "
                    "and add deployment checks that prevent sensitive artifacts from "
                    "being published."
                ),
                confidence="high",
                tags=["web", "exposure"],
                reproduction=["Request %s in a browser or with curl." % url],
            ),
            technology="web",
            technique="sensitive-file-exposure",
        )

    def _forms(self, host: LiveHost) -> None:
        parser = FormParser()
        try:
            parser.feed(host.body_sample)
        except Exception:
            return
        for form in parser.forms[:10]:
            method = str(form.get("method", "get")).lower()
            inputs = form.get("inputs", [])
            names = [str(item.get("name", "")).lower() for item in inputs]  # type: ignore[union-attr]
            password_fields = [
                item for item in inputs if str(item.get("type", "")).lower() == "password"  # type: ignore[union-attr]
            ]
            has_csrf = any("csrf" in name or "token" in name for name in names)
            if method == "post" and not has_csrf:
                self._add(
                    Finding(
                        severity="Medium",
                        title="POST form has no obvious anti-CSRF token",
                        asset=urljoin(host.url, str(form.get("action", ""))),
                        evidence="Form inputs: %s" % ", ".join(n for n in names if n)[:300],
                        recommendation=(
                            "Confirm whether server-side CSRF protection exists. If not, "
                            "require per-request anti-CSRF tokens or SameSite-backed controls "
                            "for state-changing requests."
                        ),
                        confidence="low",
                        tags=["web", "csrf", "manual-review"],
                        reproduction=[
                            "Review the POST form at %s." % host.url,
                            "Confirm whether a server-side CSRF control is present before submission.",
                        ],
                    ),
                    technology="web",
                    technique="csrf-form-review",
                )
            for item in password_fields:
                autocomplete = str(item.get("autocomplete", "")).lower()
                if autocomplete not in {"current-password", "new-password"}:
                    self._add(
                        Finding(
                            severity="Low",
                            title="Password field lacks explicit autocomplete policy",
                            asset=host.url,
                            evidence="Password input name: %s" % item.get("name", ""),
                            recommendation=(
                                "Set autocomplete to current-password or new-password to "
                                "improve credential manager behavior."
                            ),
                            confidence="medium",
                            tags=["web", "auth"],
                            reproduction=["Inspect password fields on %s." % host.url],
                        ),
                        technology="web",
                        technique="auth-form-review",
                    )

    def _js_secrets(self, host: LiveHost) -> None:
        bodies = [("inline page", host.body_sample)]
        script_urls = [
            urljoin(host.url, match)
            for match in SCRIPT_RE.findall(host.body_sample)
            if is_same_host_or_subpath(host.url, urljoin(host.url, match))
        ][:8]
        for script_url in script_urls:
            if self.policy.remaining_budget(host.host) <= 2:
                break
            try:
                _, _, script_body = self.http.fetch(script_url, max_bytes=350000)
            except Exception:
                continue
            bodies.append((script_url, script_body))

        matches: List[str] = []
        for source, body in bodies:
            for label, value in find_secret_candidates(body):
                matches.append("%s: %s=%s" % (source, label, redact_secret(value)))
        if matches:
            self._add(
                Finding(
                    severity="Medium",
                    title="Potential secret material exposed in client-side JavaScript",
                    asset=host.url,
                    evidence="; ".join(matches[:8]),
                    recommendation=(
                        "Manually confirm whether the values are live secrets. Rotate any valid exposed "
                        "credentials and move secret-bearing operations server-side."
                    ),
                    confidence="low",
                    tags=["web", "javascript", "secrets", "manual-review"],
                    reproduction=[
                        "Fetch the affected page/scripts for %s." % host.url,
                        "Search for the redacted key names shown in evidence and validate ownership without using the secret.",
                    ],
                ),
                technology="javascript",
                technique="js-secret-review",
            )

    def _auth_surface(self, host: LiveHost) -> None:
        body = host.body_sample.lower()
        indicators = []
        patterns = {
            "login": ("/login", "sign in", "signin", "log in"),
            "password reset": ("forgot password", "reset password", "/password/reset"),
            "oauth": ("oauth", "openid", "authorize?", "client_id="),
            "saml": ("saml", "sso", "single sign-on"),
            "mfa": ("mfa", "2fa", "multi-factor", "multi factor"),
        }
        for label, terms in patterns.items():
            if any(term in body for term in terms):
                indicators.append(label)
        if indicators:
            self._add(
                Finding(
                    severity="Info",
                    title="Authentication surface discovered",
                    asset=host.url,
                    evidence="Observed auth indicators: %s" % ", ".join(sorted(set(indicators))),
                    recommendation=(
                        "Review authentication flows manually for authorization, CSRF, callback, "
                        "session fixation, weak reset, and OAuth/SAML misconfiguration issues."
                    ),
                    confidence="medium",
                    tags=["web", "auth", "recon"],
                    reproduction=["Open %s and inspect auth-related links, forms, and redirects." % host.url],
                ),
                technology="auth",
                technique="auth-surface-discovery",
            )

    def _graphql(self, host: LiveHost, active_validation: bool) -> None:
        candidates = []
        if "graphql" in host.body_sample.lower():
            candidates.append(host.url)
        candidates.extend(urljoin(host.url, path) for path in ("/graphql", "/api/graphql"))
        seen = set()
        for url in candidates:
            if url in seen or self.policy.remaining_budget(host.host) <= 2:
                continue
            seen.add(url)
            try:
                status, headers, body = self.http.fetch(url, max_bytes=80000)
            except Exception:
                continue
            if status in {200, 400, 405} and "graphql" in (body + str(headers)).lower():
                self._add(
                    Finding(
                        severity="Low",
                        title="GraphQL endpoint discovered",
                        asset=url,
                        evidence="Endpoint returned HTTP %s with GraphQL indicators." % status,
                        recommendation=(
                            "Confirm authorization, rate limiting, query depth limits, and "
                            "whether introspection should be disabled in production."
                        ),
                        confidence="medium",
                        tags=["web", "graphql", "manual-review"],
                        reproduction=["Request %s and review GraphQL behavior." % url],
                    ),
                    technology="graphql",
                    technique="graphql-discovery",
                )
                if active_validation:
                    self._graphql_introspection(url, host)

    def _graphql_introspection(self, url: str, host: LiveHost) -> None:
        query = (
            b'{"query":"query{__schema{queryType{name}mutationType{name}'
            b'types{name kind fields{name args{name type{name kind ofType{name kind}}}}}}}"}'
        )
        try:
            status, headers, body = self.http.fetch(
                url,
                method="POST",
                data=query,
                headers={"Content-Type": "application/json"},
                max_bytes=120000,
            )
        except Exception:
            return
        if status == 200 and "__schema" in body:
            evidence = summarize_body(body)
            sensitive_terms = find_sensitive_graphql_terms(body)
            if sensitive_terms:
                evidence += " Sensitive schema terms: %s" % ", ".join(sensitive_terms[:12])
            self._add(
                Finding(
                    severity="Medium",
                    title="GraphQL introspection is enabled",
                    asset=url,
                    evidence=evidence,
                    recommendation=(
                        "Disable production introspection unless it is intentionally public, "
                        "and ensure schema access does not reveal sensitive operations."
                    ),
                    confidence="high",
                    tags=["web", "graphql"],
                    reproduction=[
                        "POST a GraphQL introspection query to %s." % url,
                        "Confirm the response includes __schema metadata.",
                    ],
                ),
                technology="graphql",
                technique="graphql-introspection",
            )

    def _web3_dapp_surface(self, host: LiveHost) -> None:
        body = host.body_sample
        hints = [hint for hint in CHAIN_HINTS if hint in body.lower()]
        addresses = sorted(set(ADDRESS_RE.findall(body)))
        script_urls = [
            urljoin(host.url, match)
            for match in SCRIPT_RE.findall(body)
            if is_same_host_or_subpath(host.url, urljoin(host.url, match))
        ][:8]
        for script_url in script_urls:
            if self.policy.remaining_budget(host.host) <= 2:
                break
            try:
                _, _, script_body = self.http.fetch(script_url, max_bytes=250000)
            except Exception:
                continue
            hints.extend(hint for hint in CHAIN_HINTS if hint in script_body.lower())
            addresses.extend(ADDRESS_RE.findall(script_body))
        hints = sorted(set(hints))
        addresses = sorted(set(addresses))
        if hints or addresses:
            evidence = []
            if hints:
                evidence.append("Web3 hints: %s" % ", ".join(hints[:10]))
            if addresses:
                evidence.append("Contract-like addresses: %s" % ", ".join(addresses[:12]))
            self._add(
                Finding(
                    severity="Info",
                    title="Web3 attack surface discovered in client application",
                    asset=host.url,
                    evidence="; ".join(evidence),
                    recommendation=(
                        "Map discovered contracts to verified source, check chain and proxy "
                        "configuration, and run static analysis on verified Solidity sources."
                    ),
                    confidence="medium",
                    tags=["web3", "recon"],
                    reproduction=["Load %s and inspect bundled JavaScript for web3 dependencies." % host.url],
                ),
                technology="web3",
                technique="dapp-surface-discovery",
            )


class SolidityHunter:
    def __init__(self, state: HuntState, memory: MemoryDB) -> None:
        self.state = state
        self.memory = memory

    def run(self, paths: Sequence[Path]) -> None:
        if not paths:
            return
        print("[hunt:web3] Running Solidity static checks")
        for path in paths:
            for source_path in expand_solidity_paths(path):
                try:
                    source = source_path.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    self.state.notes.append("Could not read %s: %s" % (source_path, exc))
                    continue
                self._analyze_source(source_path, source)

    def _add(self, finding: Finding, technique: str) -> None:
        self.state.findings.append(finding)
        self.memory.record_observation(
            self.state.target,
            technology="solidity",
            technique=technique,
            outcome="candidate",
            severity=finding.severity,
            title=finding.title,
        )

    def _analyze_source(self, path: Path, source: str) -> None:
        lines = source.splitlines()
        if re.search(r"pragma\s+solidity\s+\^?0\.[0-7]\.", source):
            self._add(
                Finding(
                    severity="Medium",
                    title="Solidity source uses an old compiler family",
                    asset=str(path),
                    evidence=first_matching_line(lines, r"pragma\s+solidity"),
                    recommendation="Upgrade to a currently supported compiler and rerun tests/audits.",
                    confidence="medium",
                    tags=["web3", "solidity"],
                    reproduction=["Review pragma in %s." % path],
                ),
                technique="solidity-compiler-review",
            )
        if "tx.origin" in source:
            self._add(
                Finding(
                    severity="High",
                    title="tx.origin is used in contract logic",
                    asset=str(path),
                    evidence=first_matching_line(lines, r"tx\.origin"),
                    recommendation="Use msg.sender with explicit role checks instead of tx.origin.",
                    confidence="medium",
                    tags=["web3", "authorization"],
                    reproduction=["Search %s for tx.origin usage and inspect authorization paths." % path],
                ),
                technique="tx-origin-review",
            )
        if re.search(r"\.delegatecall\s*\(", source):
            self._add(
                Finding(
                    severity="High",
                    title="delegatecall usage requires manual authorization review",
                    asset=str(path),
                    evidence=first_matching_line(lines, r"\.delegatecall\s*\("),
                    recommendation=(
                        "Ensure delegatecall targets are immutable or allowlisted and cannot be "
                        "controlled by untrusted users."
                    ),
                    confidence="medium",
                    tags=["web3", "delegatecall"],
                    reproduction=["Inspect delegatecall target control flow in %s." % path],
                ),
                technique="delegatecall-review",
            )
        if re.search(r"\.call\s*\{?[^;]*value\s*:", source, re.S):
            self._add(
                Finding(
                    severity="Medium",
                    title="Value-transferring low-level call found",
                    asset=str(path),
                    evidence=first_matching_line(lines, r"\.call\s*\{?[^;]*value\s*:"),
                    recommendation=(
                        "Check reentrancy protections, state-update ordering, and return-value handling."
                    ),
                    confidence="low",
                    tags=["web3", "reentrancy", "manual-review"],
                    reproduction=["Review value-transferring call sites in %s." % path],
                ),
                technique="low-level-call-review",
            )
        if re.search(r"\bselfdestruct\s*\(", source):
            self._add(
                Finding(
                    severity="High",
                    title="selfdestruct is present",
                    asset=str(path),
                    evidence=first_matching_line(lines, r"\bselfdestruct\s*\("),
                    recommendation="Remove selfdestruct or strictly restrict and document the shutdown path.",
                    confidence="medium",
                    tags=["web3", "availability"],
                    reproduction=["Inspect selfdestruct reachability in %s." % path],
                ),
                technique="selfdestruct-review",
            )
        if "block.timestamp" in source or "now" in source:
            self._add(
                Finding(
                    severity="Low",
                    title="Block timestamp is used in contract logic",
                    asset=str(path),
                    evidence=first_matching_line(lines, r"block\.timestamp|\bnow\b"),
                    recommendation=(
                        "Ensure timestamp dependence tolerates miner/validator manipulation windows."
                    ),
                    confidence="low",
                    tags=["web3", "timestamp", "manual-review"],
                    reproduction=["Review time-dependent logic in %s." % path],
                ),
                technique="timestamp-dependence-review",
            )


class AIAdvisor:
    """Optional local/remote AI hook via a user-supplied command.

    The command receives a JSON file path as its final argument and should print
    Markdown guidance to stdout. This keeps secrets/API choices out of this tool.
    Example: --ai-command "python3 my_llm_reporter.py"
    """

    def __init__(self, command: Optional[str]) -> None:
        self.command = command

    def summarize(self, state: HuntState) -> str:
        if not self.command:
            return heuristic_summary(state)
        payload = {
            "target": state.target,
            "live_hosts": [host.__dict__ for host in state.live_hosts],
            "findings": [finding.__dict__ for finding in state.findings],
            "notes": state.notes,
        }
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", delete=False) as handle:
            json.dump(payload, handle, indent=2, default=list)
            temp_name = handle.name
        try:
            result = subprocess.run(
                shlex.split(self.command) + [temp_name],
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
            return heuristic_summary(state) + "\n\nAI command failed: %s" % result.stderr.strip()
        except Exception as exc:
            return heuristic_summary(state) + "\n\nAI command failed: %s" % exc
        finally:
            try:
                os.unlink(temp_name)
            except OSError:
                pass


class ReportWriter:
    def __init__(self, output_dir: Path, advisor: AIAdvisor) -> None:
        self.output_dir = output_dir
        self.advisor = advisor

    def write(self, state: HuntState) -> Path:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        timestamp = dt.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        path = self.output_dir / ("%s_%s_report.md" % (state.target.replace(".", "_"), timestamp))
        content = self._render(state)
        path.write_text(content, encoding="utf-8")
        return path

    def _render(self, state: HuntState) -> str:
        confirmed = [f for f in state.findings if f.confidence == "high" and f.severity != "Info"]
        candidates = [f for f in state.findings if f not in confirmed]
        ai_summary = self.advisor.summarize(state)
        lines = [
            "# Bug Bounty Report: %s" % state.target,
            "",
            "Generated: %s" % (dt.datetime.utcnow().isoformat() + "Z"),
            "",
            "## Executive Summary",
            "",
            ai_summary,
            "",
            "## Scope and Methodology",
            "",
            "- Target root: `%s`" % state.target,
            "- Recon: certificate transparency, bounded DNS wordlist, live HTTP probing",
            "- Validation: low-impact HTTP checks, header/cookie/CORS review, limited exposure checks",
            "- Web3: DApp surface discovery and optional Solidity static checks",
            "- Safety: explicit authorization checkpoint, host scope enforcement, per-host request budgets",
            "",
            "## Assets Reviewed",
            "",
        ]
        if state.live_hosts:
            for host in state.live_hosts:
                techs = ", ".join(sorted(host.technologies)) or "unknown"
                title = (" - " + host.title) if host.title else ""
                lines.append("- `%s` HTTP %s, tech: %s%s" % (host.url, host.status, techs, title))
        else:
            lines.append("- No live HTTP hosts were identified.")

        lines.extend(["", "## Confirmed Findings", ""])
        if confirmed:
            for index, finding in enumerate(confirmed, 1):
                lines.extend(render_finding(index, finding))
        else:
            lines.append("No high-confidence reportable findings were confirmed by the automated checks.")

        lines.extend(["", "## Candidates and Manual Review Items", ""])
        if candidates:
            for index, finding in enumerate(candidates, 1):
                lines.extend(render_finding(index, finding))
        else:
            lines.append("No candidate findings were recorded.")

        if state.notes:
            lines.extend(["", "## Notes", ""])
            for note in state.notes:
                lines.append("- %s" % note)
        lines.append("")
        return "\n".join(lines)


class PolicyHTMLParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title_chunks: List[str] = []
        self.text_chunks: List[str] = []
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: Sequence[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() == "title":
            self._in_title = True
        if tag.lower() in {"p", "div", "section", "br", "li", "tr", "td", "th", "h1", "h2", "h3", "h4"}:
            self.text_chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False
        if tag.lower() in {"p", "div", "section", "li", "tr", "h1", "h2", "h3", "h4"}:
            self.text_chunks.append("\n")

    def handle_data(self, data: str) -> None:
        text = html_lib.unescape(data).strip()
        if not text:
            return
        if self._in_title:
            self.title_chunks.append(text)
        self.text_chunks.append(text + " ")

    @property
    def title(self) -> str:
        return " ".join(self.title_chunks).strip()

    @property
    def text(self) -> str:
        lines = []
        for line in "".join(self.text_chunks).splitlines():
            clean = re.sub(r"\s+", " ", line).strip()
            if clean:
                lines.append(clean)
        return "\n".join(lines)


class ProgramPolicyParser:
    def fetch_and_parse(self, source: str, platform: str = "auto") -> ProgramPolicy:
        raw = self._fetch_policy_source(source)
        title, text = self._html_to_text(raw)
        detected_platform = self._detect_platform(source, platform)
        name = self._program_name(source, title)
        in_scope, out_of_scope = self._extract_scope_assets(text, source)
        classes = self._extract_keyword_lines(
            text,
            ("eligible", "accepted", "vulnerability", "vulnerabilities", "we pay", "reward"),
            ("xss", "csrf", "idor", "ssrf", "rce", "sqli", "injection", "auth", "oauth", "graphql", "web3"),
        )
        payouts = self._extract_keyword_lines(
            text,
            ("payout", "reward", "bounty", "$", "critical", "high", "medium", "low"),
            ("$", "critical", "high", "medium", "low"),
        )
        prohibited = self._extract_keyword_lines(
            text,
            ("out of scope", "prohibited", "not allowed", "do not", "forbidden", "social engineering", "denial"),
            ("dos", "ddos", "social", "physical", "spam", "phishing", "destructive", "brute force"),
        )
        roots = extract_root_targets(in_scope)
        return ProgramPolicy(
            name=name,
            platform=detected_platform,
            policy_url=source,
            raw_text=text,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            vulnerability_classes=classes,
            payout_ranges=payouts,
            prohibited_testing=prohibited,
            root_targets=roots,
        )

    def _fetch_policy_source(self, source: str) -> str:
        parsed = urlparse(source)
        if parsed.scheme in {"http", "https"}:
            request = Request(
                source,
                headers={
                    "User-Agent": "ai-bounty-assistant/0.1 policy-reader",
                    "Accept": "text/html,text/plain,*/*",
                },
            )
            with urlopen(request, timeout=15) as response:
                raw = response.read(2000000)
                charset = response.headers.get_content_charset() or "utf-8"
                return raw.decode(charset, errors="replace")
        if parsed.scheme == "file":
            return Path(parsed.path).read_text(encoding="utf-8", errors="replace")
        path = Path(source)
        if path.exists():
            return path.read_text(encoding="utf-8", errors="replace")
        raise ValueError("policy source must be an http(s) URL or local file path: %s" % source)

    def _html_to_text(self, raw: str) -> Tuple[str, str]:
        if "<" not in raw or ">" not in raw:
            text = "\n".join(re.sub(r"\s+", " ", line).strip() for line in raw.splitlines() if line.strip())
            return "", text
        parser = PolicyHTMLParser()
        parser.feed(raw)
        return parser.title, parser.text

    def _detect_platform(self, source: str, platform: str) -> str:
        if platform and platform != "auto":
            return platform
        host = (urlparse(source).hostname or "").lower()
        if "hackerone" in host:
            return "hackerone"
        if "bugcrowd" in host:
            return "bugcrowd"
        return "generic"

    def _program_name(self, source: str, title: str) -> str:
        if title:
            return title.split("|")[0].strip()[:120]
        parsed = urlparse(source)
        parts = [part for part in parsed.path.split("/") if part]
        return parts[-1] if parts else (parsed.hostname or "program")

    def _extract_scope_assets(self, text: str, source: str) -> Tuple[List[str], List[str]]:
        in_scope: Set[str] = set()
        out_scope: Set[str] = set()
        all_assets: Set[str] = set()
        source_host = urlparse(source).hostname or ""
        for line in text.splitlines():
            lower = line.lower()
            assets = extract_assets_from_text(line)
            assets = [asset for asset in assets if not asset_belongs_to_platform(asset, source_host)]
            all_assets.update(assets)
            if any(term in lower for term in ("out of scope", "out-of-scope", "not in scope", "excluded")):
                out_scope.update(assets)
            elif any(term in lower for term in ("in scope", "in-scope", "eligible", "asset", "domain", "ip range")):
                in_scope.update(assets)
        if not in_scope:
            in_scope.update(all_assets - out_scope)
        return sorted(in_scope), sorted(out_scope)

    def _extract_keyword_lines(
        self,
        text: str,
        section_terms: Sequence[str],
        detail_terms: Sequence[str],
    ) -> List[str]:
        matches = []
        for line in text.splitlines():
            lower = line.lower()
            if any(term in lower for term in section_terms) and any(term in lower for term in detail_terms):
                matches.append(line[:240])
        return unique_preserve_order(matches)[:20]


class ProgramScopeWriter:
    def __init__(self, scope_path: Path) -> None:
        self.scope_path = scope_path

    def write(self, policy: ProgramPolicy) -> Path:
        self.scope_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "program: %s" % yaml_quote(policy.name),
            "platform: %s" % yaml_quote(policy.platform),
            "policy_url: %s" % yaml_quote(policy.policy_url),
            "in_scope:",
        ]
        lines.extend("  - %s" % yaml_quote(asset) for asset in policy.in_scope)
        lines.append("out_of_scope:")
        lines.extend("  - %s" % yaml_quote(asset) for asset in policy.out_of_scope)
        lines.append("prohibited_testing:")
        lines.extend("  - %s" % yaml_quote(item) for item in policy.prohibited_testing)
        lines.append("vulnerability_classes:")
        lines.extend("  - %s" % yaml_quote(item) for item in policy.vulnerability_classes)
        lines.append("payout_ranges:")
        lines.extend("  - %s" % yaml_quote(item) for item in policy.payout_ranges)
        lines.append("")
        self.scope_path.write_text("\n".join(lines), encoding="utf-8")
        return self.scope_path


class TacticalPlanWriter:
    def __init__(self, output_path: Path) -> None:
        self.output_path = output_path

    def write(self, policy: ProgramPolicy, target: str) -> Path:
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "# Tactical Hunt Plan: %s" % policy.name,
            "",
            "Policy: %s" % policy.policy_url,
            "Primary target: `%s`" % target,
            "",
            "## Scope",
            "",
        ]
        if policy.in_scope:
            lines.extend("- In scope: `%s`" % asset for asset in policy.in_scope[:30])
        else:
            lines.append("- No explicit in-scope assets were extracted; review the policy manually before testing.")
        if policy.out_of_scope:
            lines.append("")
            lines.extend("- Out of scope: `%s`" % asset for asset in policy.out_of_scope[:30])
        lines.extend(["", "## Priorities", ""])
        priorities = [
            "Start with live host discovery and technology fingerprinting.",
            "Prioritize High/Critical eligible classes and higher payout ranges.",
            "Review auth, session, CORS, exposed files, GraphQL, and JavaScript secrets before deeper manual testing.",
            "Keep testing non-destructive and inside the generated scope file.",
        ]
        if policy.vulnerability_classes:
            priorities.append("Policy-mentioned classes: %s." % "; ".join(policy.vulnerability_classes[:8]))
        if policy.payout_ranges:
            priorities.append("Payout hints: %s." % "; ".join(policy.payout_ranges[:5]))
        lines.extend("- %s" % item for item in priorities)
        if policy.prohibited_testing:
            lines.extend(["", "## Safety Notes", ""])
            lines.extend("- %s" % item for item in policy.prohibited_testing[:12])
        lines.append("")
        self.output_path.write_text("\n".join(lines), encoding="utf-8")
        return self.output_path


class DuplicateChecker:
    def __init__(self, cache_dir: Path, ai_command: Optional[str] = None) -> None:
        self.cache_dir = cache_dir
        self.ai_command = ai_command

    def run(self, policy: ProgramPolicy, findings: Sequence[Finding]) -> Dict[int, DuplicateMatch]:
        print("[duplicates] Checking likely duplicates")
        records = self._load_sources(policy)
        matches: Dict[int, DuplicateMatch] = {}
        for index, finding in enumerate(findings):
            if not is_duplicate_check_candidate(finding):
                continue
            candidates = self._prefilter(finding, records)
            best = self._best_match(finding, candidates)
            if best and best.confidence > 0.70:
                finding.likely_duplicate = True
                finding.duplicate_match = {
                    "confidence": round(best.confidence, 3),
                    "title": best.title,
                    "url": best.url,
                    "reason": best.reason,
                }
                matches[index] = best
        print("[duplicates] Flagged %s likely duplicate(s)" % len(matches))
        return matches

    def _load_sources(self, policy: ProgramPolicy) -> List[Dict[str, str]]:
        if policy.platform != "hackerone":
            return []
        handle = hackerone_handle(policy.policy_url)
        cache_key = hashlib.sha256(("%s:%s" % (policy.platform, handle)).encode("utf-8")).hexdigest()
        cache_path = self.cache_dir / ("%s.json" % cache_key)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        if cache_path.exists() and time.time() - cache_path.stat().st_mtime < 86400:
            try:
                return json.loads(cache_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        records = self._fetch_hackerone_reports(handle)
        cache_path.write_text(json.dumps(records, indent=2), encoding="utf-8")
        return records

    def _fetch_hackerone_reports(self, handle: str) -> List[Dict[str, str]]:
        records = []
        if handle:
            records.extend(self._fetch_hackerone_query("team:%s disclosed:true" % handle))
        records.extend(self._fetch_hackerone_query("disclosed:true"))
        return unique_report_records(records)[:50]

    def _fetch_hackerone_query(self, search_query: str) -> List[Dict[str, str]]:
        query = """
        query DisclosedReports($query: String!) {
          reports(first: 25, query: $query) {
            nodes {
              title
              url
              disclosed_at
              weakness { name }
              team { handle }
            }
          }
        }
        """
        payload = json.dumps({"query": query, "variables": {"query": search_query}}).encode("utf-8")
        request = Request(
            "https://hackerone.com/graphql",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "ai-bounty-assistant/0.1 duplicate-check",
            },
        )
        try:
            with urlopen(request, timeout=15) as response:
                data = json.loads(response.read(2000000).decode("utf-8", errors="replace"))
        except Exception:
            return []
        nodes = data.get("data", {}).get("reports", {}).get("nodes", []) if isinstance(data, dict) else []
        records = []
        for node in nodes:
            if not isinstance(node, dict):
                continue
            weakness = node.get("weakness") or {}
            records.append(
                {
                    "title": str(node.get("title") or ""),
                    "url": str(node.get("url") or ""),
                    "body": " ".join(
                        [
                            str(node.get("title") or ""),
                            str(weakness.get("name") if isinstance(weakness, dict) else ""),
                            str(node.get("disclosed_at") or ""),
                        ]
                    ),
                }
            )
        return records

    def _prefilter(self, finding: Finding, records: Sequence[Dict[str, str]]) -> List[Dict[str, str]]:
        finding_tokens = token_set(" ".join([finding.title, finding.asset, finding.evidence, " ".join(finding.tags)]))
        candidates = []
        for record in records:
            record_tokens = token_set(" ".join([record.get("title", ""), record.get("body", "")]))
            if finding_tokens & record_tokens:
                candidates.append(record)
        return candidates[:20]

    def _best_match(self, finding: Finding, candidates: Sequence[Dict[str, str]]) -> Optional[DuplicateMatch]:
        best: Optional[DuplicateMatch] = None
        for candidate in candidates:
            ai_match = self._ai_score(finding, candidate)
            if ai_match:
                score, reason = ai_match
            else:
                score = jaccard_similarity(
                    token_set(" ".join([finding.title, finding.asset, finding.evidence, " ".join(finding.tags)])),
                    token_set(" ".join([candidate.get("title", ""), candidate.get("body", "")])),
                )
                reason = "Token overlap between finding title/evidence/tags and disclosed report metadata."
            if best is None or score > best.confidence:
                best = DuplicateMatch(score, candidate.get("title", ""), candidate.get("url", ""), reason)
        return best

    def _ai_score(self, finding: Finding, candidate: Dict[str, str]) -> Optional[Tuple[float, str]]:
        if not self.ai_command:
            return None
        payload = {"finding": finding.__dict__, "candidate": candidate}
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", delete=False) as handle:
            json.dump(payload, handle, indent=2, default=list)
            temp_name = handle.name
        try:
            result = subprocess.run(
                shlex.split(self.ai_command) + [temp_name],
                check=False,
                capture_output=True,
                text=True,
                timeout=45,
            )
            if result.returncode != 0 or not result.stdout.strip():
                return None
            data = json.loads(result.stdout)
            return float(data.get("confidence", 0.0)), str(data.get("reason", "AI similarity score"))
        except Exception:
            return None
        finally:
            try:
                os.unlink(temp_name)
            except OSError:
                pass


class ImpactAmplifier:
    def run(self, state: HuntState, active_validation: bool) -> None:
        print("[impact] Adding evidence-only amplification notes")
        for finding in state.findings:
            if finding.likely_duplicate:
                continue
            finding.amplification.extend(self._notes_for(finding, active_validation))

    def _notes_for(self, finding: Finding, active_validation: bool) -> List[str]:
        haystack = " ".join([finding.title, finding.evidence, " ".join(finding.tags)]).lower()
        notes = []
        if "ssrf" in haystack:
            notes.append(
                "SSRF follow-on: document whether the affected request can reach metadata service roots "
                "for AWS, GCP, Azure, DigitalOcean, Oracle Cloud, and Alibaba Cloud. Do not request "
                "credential or token paths; record only harmless status/blocked evidence."
            )
        if "cors" in haystack:
            notes.append(
                "CORS browser PoC (non-exfiltrating): `fetch('%s', {credentials: 'include'}).then(r => "
                "console.log(r.status, r.headers.get('content-type')))`; confirm the response is readable "
                "without sending data anywhere." % finding.asset
            )
        if "idor" in haystack or "authorization" in haystack:
            notes.append(
                "IDOR follow-on: compare only user-supplied authorized test IDs. Record object type, "
                "expected owner, observed owner, and whether adjacent IDs are guessable; do not enumerate "
                "unowned records."
            )
        if "redirect" in haystack:
            notes.append(
                "Open redirect follow-on: map nearby OAuth/OIDC endpoints and document a theoretical "
                "authorization-code leakage chain. Do not capture live tokens or redirect real users."
            )
        if "ssti" in haystack or "template" in haystack:
            notes.append(
                "SSTI follow-on: use harmless arithmetic/string-render checks only, such as confirming "
                "whether a template expression is evaluated. Do not run command-execution payloads."
            )
        if "graphql" in haystack:
            if active_validation:
                notes.append(
                    "GraphQL follow-on: introspection was permitted by active validation. Review schema "
                    "metadata for sensitive mutations such as user, role, billing, token, invite, or admin operations."
                )
            else:
                notes.append(
                    "GraphQL follow-on: rerun with `--active-validation` only if policy allows introspection checks, "
                    "then review sensitive mutations manually."
                )
        if not notes:
            notes.append(
                "Manual follow-on: verify exploitability, authorization boundaries, affected roles, and business "
                "impact using only accounts and data you are authorized to test."
            )
        return notes


class ProgramReportWriter:
    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir

    def write_findings(self, state: HuntState, policy: ProgramPolicy) -> List[Path]:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        paths = []
        reportable = [
            finding
            for finding in state.findings
            if not finding.likely_duplicate
            and finding.confidence == "high"
            and SEVERITY_ORDER.get(finding.severity, 0) >= SEVERITY_ORDER["Medium"]
        ]
        for index, finding in enumerate(reportable, 1):
            slug = safe_slug("%s-%s" % (finding.severity, finding.title))[:80]
            path = self.output_dir / ("%s_%02d_%s.md" % (safe_slug(policy.name)[:40], index, slug))
            content = self._render_finding(finding, policy)
            path.write_text(content, encoding="utf-8")
            finding.report_path = str(path)
            paths.append(path)
        return paths

    def _render_finding(self, finding: Finding, policy: ProgramPolicy) -> str:
        lines = [
            "# [%s] %s" % (finding.severity, finding.title),
            "",
            "Program: %s" % policy.name,
            "Policy: %s" % policy.policy_url,
            "Asset: `%s`" % finding.asset,
            "Confidence: %s" % finding.confidence,
            "",
            "## Summary",
            "",
            finding.evidence or "Evidence captured by the assistant.",
            "",
            "## Reproduction Steps",
            "",
        ]
        for index, step in enumerate(finding.reproduction or ["Review the affected asset and evidence above."], 1):
            lines.append("%s. %s" % (index, step))
        lines.extend(["", "## Impact Amplification", ""])
        lines.extend("- %s" % note for note in (finding.amplification or ["No additional amplification notes."]))
        lines.extend(
            [
                "",
                "## Duplicate Check",
                "",
                "No likely public duplicate exceeded the 70% threshold.",
                "",
                "## Policy and Payout Context",
                "",
            ]
        )
        if policy.payout_ranges:
            lines.extend("- %s" % item for item in policy.payout_ranges[:8])
        else:
            lines.append("- No payout range was extracted automatically; review the policy manually.")
        lines.extend(["", "## Recommended Remediation", "", finding.recommendation, ""])
        return "\n".join(lines)


class SubmissionTracker:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            create table if not exists programs (
                id integer primary key autoincrement,
                name text not null,
                platform text not null,
                policy_url text not null,
                created_at text not null
            );
            create table if not exists runs (
                id integer primary key autoincrement,
                program_id integer not null,
                target text not null,
                started_at text not null,
                summary text
            );
            create table if not exists findings (
                id integer primary key autoincrement,
                run_id integer not null,
                title text not null,
                severity text not null,
                asset text not null,
                confidence text not null,
                likely_duplicate integer not null,
                report_path text
            );
            create table if not exists duplicate_matches (
                id integer primary key autoincrement,
                finding_id integer not null,
                confidence real not null,
                title text,
                url text,
                reason text
            );
            create table if not exists submissions (
                id integer primary key autoincrement,
                finding_id integer not null,
                platform_report_id text,
                platform_report_url text,
                submitted_at text not null
            );
            """
        )
        self.conn.commit()

    def log_run(self, policy: ProgramPolicy, state: HuntState) -> Dict[int, int]:
        now = dt.datetime.utcnow().isoformat() + "Z"
        cur = self.conn.execute(
            "insert into programs(name, platform, policy_url, created_at) values (?, ?, ?, ?)",
            (policy.name, policy.platform, policy.policy_url, now),
        )
        program_id = int(cur.lastrowid)
        cur = self.conn.execute(
            "insert into runs(program_id, target, started_at, summary) values (?, ?, ?, ?)",
            (program_id, state.target, state.started_at, heuristic_summary(state)),
        )
        run_id = int(cur.lastrowid)
        mapping: Dict[int, int] = {}
        for index, finding in enumerate(state.findings):
            cur = self.conn.execute(
                """
                insert into findings(run_id, title, severity, asset, confidence, likely_duplicate, report_path)
                values (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    finding.title,
                    finding.severity,
                    finding.asset,
                    finding.confidence,
                    1 if finding.likely_duplicate else 0,
                    finding.report_path,
                ),
            )
            finding_id = int(cur.lastrowid)
            mapping[index] = finding_id
            if finding.duplicate_match:
                self.conn.execute(
                    """
                    insert into duplicate_matches(finding_id, confidence, title, url, reason)
                    values (?, ?, ?, ?, ?)
                    """,
                    (
                        finding_id,
                        float(finding.duplicate_match.get("confidence", 0.0)),
                        str(finding.duplicate_match.get("title", "")),
                        str(finding.duplicate_match.get("url", "")),
                        str(finding.duplicate_match.get("reason", "")),
                    ),
                )
        self.conn.commit()
        return mapping

    def record_submission(self, finding_id: int, platform_report_id: str, platform_report_url: str) -> None:
        self.conn.execute(
            """
            insert into submissions(finding_id, platform_report_id, platform_report_url, submitted_at)
            values (?, ?, ?, ?)
            """,
            (finding_id, platform_report_id, platform_report_url, dt.datetime.utcnow().isoformat() + "Z"),
        )
        self.conn.commit()


def extract_assets_from_text(text: str) -> List[str]:
    assets: List[str] = []
    assets.extend(URL_RE.findall(text))
    assets.extend(IP_RANGE_RE.findall(text))
    assets.extend(DOMAIN_RE.findall(text))
    cleaned = []
    for asset in assets:
        value = asset.rstrip(".,);]")
        if value.lower().startswith(("http://", "https://")):
            host = urlparse(value).hostname
            value = host or value
        if value and value not in cleaned:
            cleaned.append(value.lower())
    return cleaned


def asset_belongs_to_platform(asset: str, source_host: str) -> bool:
    host = urlparse(asset if "://" in asset else "https://" + asset).hostname or asset
    host = host.lower().strip("*.")
    source_host = source_host.lower()
    platform_hosts = ("hackerone.com", "bugcrowd.com", "intigriti.com")
    return host == source_host or any(host == item or host.endswith("." + item) for item in platform_hosts)


def extract_root_targets(assets: Sequence[str]) -> List[str]:
    roots = []
    for asset in assets:
        if "/" in asset and re.match(r"^\d+\.\d+\.\d+\.\d+/", asset):
            continue
        if re.match(r"^\d+\.\d+\.\d+\.\d+(?:/\d+)?$", asset):
            continue
        parsed = urlparse(asset if "://" in asset else "https://" + asset)
        host = (parsed.hostname or asset).lower().strip("*. ")
        if host and host not in roots:
            roots.append(host)
    return roots


def unique_preserve_order(values: Iterable[str]) -> List[str]:
    seen = set()
    output = []
    for value in values:
        if value not in seen:
            seen.add(value)
            output.append(value)
    return output


def unique_report_records(records: Iterable[Dict[str, str]]) -> List[Dict[str, str]]:
    seen = set()
    output = []
    for record in records:
        key = record.get("url") or record.get("title")
        if key and key not in seen:
            seen.add(key)
            output.append(record)
    return output


def yaml_quote(value: object) -> str:
    text = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return '"%s"' % text


def safe_slug(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", value.strip().lower()).strip("-")
    return slug or "item"


def find_secret_candidates(body: str) -> List[Tuple[str, str]]:
    patterns = [
        r"(?i)\b(api[_-]?key|secret|client[_-]?secret|access[_-]?token|private[_-]?key)\b\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+=]{16,})",
        r"\b(AKIA[0-9A-Z]{16})\b",
        r"\b(xox[baprs]-[A-Za-z0-9-]{20,})\b",
        r"\b(sk_live_[A-Za-z0-9]{16,})\b",
    ]
    candidates: List[Tuple[str, str]] = []
    for pattern in patterns:
        for match in re.finditer(pattern, body):
            if len(match.groups()) == 1:
                label, value = "token", match.group(1)
            else:
                label, value = match.group(1), match.group(2)
            if looks_like_secret(value):
                candidates.append((label, value))
    return unique_secret_candidates(candidates)[:20]


def find_sensitive_graphql_terms(body: str) -> List[str]:
    terms = []
    sensitive = (
        "admin",
        "role",
        "permission",
        "billing",
        "payment",
        "token",
        "secret",
        "invite",
        "password",
        "user",
        "delete",
        "impersonate",
    )
    for match in re.finditer(r'"name"\s*:\s*"([^"]+)"', body):
        name = match.group(1)
        lower = name.lower()
        if any(term in lower for term in sensitive):
            terms.append(name)
    return unique_preserve_order(terms)


def unique_secret_candidates(values: Iterable[Tuple[str, str]]) -> List[Tuple[str, str]]:
    seen = set()
    output = []
    for label, value in values:
        key = (label.lower(), value)
        if key not in seen:
            seen.add(key)
            output.append((label, value))
    return output


def looks_like_secret(value: str) -> bool:
    if len(value) < 16:
        return False
    alphabet = set(value)
    if len(alphabet) < 8:
        return False
    return shannon_entropy(value) >= 3.0


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    entropy = 0.0
    for char in set(value):
        probability = value.count(char) / len(value)
        entropy -= probability * math.log2(probability)
    return entropy


def redact_secret(value: str) -> str:
    if len(value) <= 10:
        return "<redacted>"
    return "%s...%s" % (value[:4], value[-4:])


def is_duplicate_check_candidate(finding: Finding) -> bool:
    return finding.confidence == "high" and SEVERITY_ORDER.get(finding.severity, 0) >= SEVERITY_ORDER["Medium"]


def token_set(value: str) -> Set[str]:
    stop = {
        "the",
        "and",
        "with",
        "from",
        "that",
        "this",
        "http",
        "https",
        "com",
        "www",
        "asset",
        "status",
    }
    return {token for token in re.findall(r"[a-zA-Z0-9]{3,}", value.lower()) if token not in stop}


def jaccard_similarity(left: Set[str], right: Set[str]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def hackerone_handle(policy_url: str) -> str:
    parsed = urlparse(policy_url)
    parts = [part for part in parsed.path.split("/") if part]
    if parts and parts[0] not in {"security", "bug-bounty-program"}:
        return parts[0]
    return parts[-1] if parts else ""


def extract_title(html: str) -> str:
    parser = TitleParser()
    try:
        parser.feed(html)
    except Exception:
        return ""
    return parser.title[:160]


def normalize_headers(headers: Dict[str, str]) -> Dict[str, str]:
    return {str(k).lower(): str(v) for k, v in headers.items()}


def detect_technologies(headers: Dict[str, str], body: str) -> Set[str]:
    normalized = normalize_headers(headers)
    haystack = (json.dumps(normalized) + "\n" + body[:50000]).lower()
    techs: Set[str] = set()
    markers = {
        "wordpress": ("wp-content", "wp-includes"),
        "nextjs": ("__next", "next-route"),
        "react": ("react", "data-reactroot"),
        "vue": ("vue", "__vue"),
        "angular": ("ng-version", "angular"),
        "django": ("csrftoken", "django"),
        "rails": ("x-runtime", "rails"),
        "laravel": ("laravel_session",),
        "cloudflare": ("cloudflare", "cf-ray"),
        "nginx": ("nginx",),
        "apache": ("apache",),
        "graphql": ("graphql",),
        "web3": CHAIN_HINTS,
    }
    for tech, terms in markers.items():
        if any(term in haystack for term in terms):
            techs.add(tech)
    server = normalized.get("server", "")
    if server:
        techs.add(server.split("/")[0].lower())
    return techs


def split_set_cookie(raw: str) -> List[str]:
    # urllib collapses duplicate headers in some cases. This split is imperfect
    # but avoids treating Expires commas as cookie separators.
    parts = re.split(r",\s*(?=[A-Za-z0-9_!#$%&'*+.^`|~-]+=)", raw)
    return [part.strip() for part in parts if part.strip()]


def summarize_body(body: str, limit: int = 500) -> str:
    redacted = re.sub(
        r"(?i)(secret|token|password|api[_-]?key)\s*=\s*['\"]?[^'\"\s]+",
        r"\1=<redacted>",
        body,
    )
    redacted = re.sub(r"\s+", " ", redacted).strip()
    return redacted[:limit]


def is_same_host_or_subpath(base_url: str, candidate_url: str) -> bool:
    base = urlparse(base_url)
    candidate = urlparse(candidate_url)
    return candidate.hostname == base.hostname and candidate.scheme in {"http", "https"}


def expand_solidity_paths(path: Path) -> List[Path]:
    if path.is_file() and path.suffix == ".sol":
        return [path]
    if path.is_dir():
        return sorted(path.rglob("*.sol"))
    return []


def first_matching_line(lines: Sequence[str], pattern: str) -> str:
    compiled = re.compile(pattern)
    for number, line in enumerate(lines, 1):
        if compiled.search(line):
            return "Line %s: %s" % (number, line.strip()[:240])
    return "Pattern matched, but exact line was not available."


def render_finding(index: int, finding: Finding) -> List[str]:
    lines = [
        "### %s. [%s] %s" % (index, finding.severity, finding.title),
        "",
        "- Asset: `%s`" % finding.asset,
        "- Confidence: %s" % finding.confidence,
        "- Tags: %s" % (", ".join(finding.tags) if finding.tags else "none"),
        "",
        "**Evidence**",
        "",
        finding.evidence or "No evidence recorded.",
        "",
        "**Reproduction Steps**",
        "",
    ]
    if finding.reproduction:
        for step_index, step in enumerate(finding.reproduction, 1):
            lines.append("%s. %s" % (step_index, step))
    else:
        lines.append("1. Review the affected asset and evidence above.")
    lines.extend(["", "**Recommended Fix**", "", finding.recommendation, ""])
    return lines


def heuristic_summary(state: HuntState) -> str:
    severity_counts: Dict[str, int] = {}
    for finding in state.findings:
        severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1
    pieces = [
        "The automated hunt reviewed %s live host(s) under `%s` and recorded %s finding(s)."
        % (len(state.live_hosts), state.target, len(state.findings))
    ]
    if severity_counts:
        pieces.append(
            "Severity distribution: %s."
            % ", ".join("%s=%s" % (k, severity_counts[k]) for k in sorted(severity_counts))
        )
    confirmed = [f for f in state.findings if f.confidence == "high" and f.severity != "Info"]
    if confirmed:
        pieces.append(
            "High-confidence items should be reviewed first: %s."
            % "; ".join(f.title for f in confirmed[:5])
        )
    else:
        pieces.append("No high-confidence reportable issue was confirmed by the automated checks.")
    return " ".join(pieces)


def load_wordlist(path: Optional[Path]) -> List[str]:
    if not path:
        return list(DEFAULT_WORDLIST)
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.startswith("#")
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Authorized AI-assisted bug bounty terminal workflow",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command")

    def add_common(run: argparse.ArgumentParser) -> None:
        run.add_argument("target", help="Target root domain or URL")
        run.add_argument("--yes", action="store_true", help="Confirm authorization and checkpoints")
        run.add_argument("--allow-private", action="store_true", help="Allow private/reserved IP targets")
        run.add_argument("--max-hosts", type=int, default=30, help="Maximum scoped hosts to probe")
        run.add_argument("--max-requests-per-host", type=int, default=40, help="HTTP request budget per host")
        run.add_argument("--delay", type=float, default=0.75, help="Delay between requests to each host")
        run.add_argument("--timeout", type=float, default=8.0, help="Network timeout in seconds")
        run.add_argument("--wordlist", type=Path, help="Subdomain wordlist file")
        run.add_argument("--contract-path", action="append", type=Path, default=[], help="Solidity file or directory")
        run.add_argument("--active-validation", action="store_true", help="Enable extra safe active checks")
        run.add_argument("--memory", type=Path, default=Path(".bounty_memory/memory.sqlite3"))
        run.add_argument("--reports", type=Path, default=Path("reports"))
        run.add_argument("--ai-command", help="Optional command that receives hunt JSON and prints Markdown")

    autopilot = sub.add_parser("autopilot", help="Run recon, hunt, memory recommendations, and report")
    add_common(autopilot)

    memory = sub.add_parser("memory", help="Show learned technique memory")
    memory.add_argument("--memory", type=Path, default=Path(".bounty_memory/memory.sqlite3"))

    program = sub.add_parser("program", help="Run the six-stage bounty program workflow")
    program.add_argument("policy_url", help="Program policy URL or local policy fixture path")
    program.add_argument("--target", help="Override the extracted primary target root domain")
    program.add_argument(
        "--platform",
        choices=("auto", "hackerone", "bugcrowd", "generic"),
        default="auto",
        help="Policy platform",
    )
    program.add_argument("--yes", action="store_true", help="Confirm authorization and checkpoints")
    program.add_argument("--allow-private", action="store_true", help="Allow private/reserved IP targets")
    program.add_argument("--max-hosts", type=int, default=30, help="Maximum scoped hosts to probe")
    program.add_argument("--max-requests-per-host", type=int, default=40, help="HTTP request budget per host")
    program.add_argument("--delay", type=float, default=0.75, help="Delay between requests to each host")
    program.add_argument("--timeout", type=float, default=8.0, help="Network timeout in seconds")
    program.add_argument("--wordlist", type=Path, help="Subdomain wordlist file")
    program.add_argument("--contract-path", action="append", type=Path, default=[], help="Solidity file or directory")
    program.add_argument("--active-validation", action="store_true", help="Enable extra safe active checks")
    program.add_argument("--ai-command", help="Optional command that receives JSON and prints Markdown/JSON")
    program.add_argument("--scope-out", type=Path, default=Path("scope.yml"), help="Generated scope YAML path")
    program.add_argument("--reports", type=Path, default=DEFAULT_SENTINEL_HOME / "reports", help="Report output directory")
    program.add_argument("--cache", type=Path, default=DEFAULT_SENTINEL_HOME / "cache", help="Duplicate-check cache directory")
    program.add_argument(
        "--tracker",
        type=Path,
        default=DEFAULT_SENTINEL_HOME / "submissions.sqlite3",
        help="Submission tracker SQLite path",
    )
    program.add_argument("--memory", type=Path, default=DEFAULT_SENTINEL_HOME / "memory.sqlite3")
    program.add_argument(
        "--record-submission",
        action="store_true",
        help="Prompt for manually submitted platform report IDs/URLs after report generation",
    )

    return parser


def run_autopilot(args: argparse.Namespace) -> int:
    target = normalize_domain(args.target)
    scope = Scope(target, allow_private_networks=args.allow_private)
    policy = SentinelPolicy(
        scope=scope,
        budget=RequestBudget(
            max_requests_per_host=args.max_requests_per_host,
            delay_seconds=args.delay,
            timeout_seconds=args.timeout,
        ),
        assume_yes=args.yes,
        autopilot=True,
    )
    memory = MemoryDB(args.memory)
    state = HuntState(target=target)
    hunt_id = memory.start_hunt(target, "autopilot")

    try:
        policy.require_authorization()
        policy.checkpoint(
            "Reconnaissance",
            "Will query certificate transparency, resolve a bounded wordlist, and probe live HTTP hosts.",
        )
        ReconEngine(state, policy).run(load_wordlist(args.wordlist), max_hosts=args.max_hosts)

        technologies = set()
        for host in state.live_hosts:
            technologies.update(host.technologies)
        recs = memory.recommendations(technologies)
        if recs:
            print("[memory] Techniques that worked before for detected tech:")
            for rec in recs:
                print("  - %s" % rec)

        policy.checkpoint(
            "Vulnerability hunting",
            "Will run low-impact validation checks against live in-scope hosts within request budgets.",
        )
        WebHunter(state, policy, memory).run(active_validation=args.active_validation)
        SolidityHunter(state, memory).run(args.contract_path)

        policy.checkpoint(
            "Report generation",
            "Will generate a local Markdown report with confirmed findings and manual review items.",
        )
        report_path = ReportWriter(args.reports, AIAdvisor(args.ai_command)).write(state)
        summary = heuristic_summary(state)
        memory.finish_hunt(hunt_id, summary)

        print("")
        print("Autopilot complete")
        print("Target: %s" % target)
        print("Subdomains: %s" % len(state.subdomains))
        print("Live hosts: %s" % len(state.live_hosts))
        print("Findings: %s" % len(state.findings))
        print("Report: %s" % report_path)
        return 0
    except SentinelViolation as exc:
        memory.finish_hunt(hunt_id, "Stopped by policy: %s" % exc)
        exit_with_policy_error(exc)
    except KeyboardInterrupt:
        memory.finish_hunt(hunt_id, "Interrupted")
        print("Interrupted", file=sys.stderr)
        return 130


def run_program(args: argparse.Namespace) -> int:
    print("[stage 1] Policy")
    policy = ProgramPolicyParser().fetch_and_parse(args.policy_url, platform=args.platform)
    target = normalize_domain(args.target) if args.target else choose_policy_target(policy)
    if not target:
        raise SystemExit("Could not extract a target. Rerun with --target example.com after reviewing the policy.")
    if target not in policy.in_scope:
        policy.in_scope = unique_preserve_order([target] + policy.in_scope)
        policy.root_targets = extract_root_targets(policy.in_scope)

    scope_path = ProgramScopeWriter(args.scope_out).write(policy)
    plan_path = TacticalPlanWriter(args.scope_out.with_name("tactical_hunt_plan.md")).write(policy, target)
    scope = Scope.from_policy_assets(
        root_domain=target,
        in_scope=policy.in_scope or [target],
        out_of_scope=policy.out_of_scope,
        prohibited_testing=policy.prohibited_testing,
        allow_private_networks=args.allow_private,
        source_path=str(scope_path),
    )
    runtime_policy = SentinelPolicy(
        scope=scope,
        budget=RequestBudget(
            max_requests_per_host=args.max_requests_per_host,
            delay_seconds=args.delay,
            timeout_seconds=args.timeout,
        ),
        assume_yes=args.yes,
        autopilot=True,
    )
    memory = MemoryDB(args.memory)
    state = HuntState(target=target)
    hunt_id = memory.start_hunt(target, "program")

    try:
        runtime_policy.require_authorization()
        runtime_policy.checkpoint(
            "Stage 2 - Recon & Hunt",
            "Will run recon and low-impact hunting inside the parsed program scope from %s." % scope_path,
        )
        print("[stage 2] Recon & Hunt")
        ReconEngine(state, runtime_policy).run(load_wordlist(args.wordlist), max_hosts=args.max_hosts)
        technologies = set()
        for host in state.live_hosts:
            technologies.update(host.technologies)
        recs = memory.recommendations(technologies)
        if recs:
            print("[memory] Techniques that worked before for detected tech:")
            for rec in recs:
                print("  - %s" % rec)
        WebHunter(state, runtime_policy, memory).run(active_validation=args.active_validation)
        SolidityHunter(state, memory).run(args.contract_path)

        runtime_policy.checkpoint(
            "Stage 3 - Duplicate Check",
            "Will compare confirmed Critical/High/Medium findings against cached public disclosed reports.",
        )
        print("[stage 3] Duplicate Check")
        duplicate_matches = DuplicateChecker(args.cache, ai_command=args.ai_command).run(policy, state.findings)

        runtime_policy.checkpoint(
            "Stage 4 - Impact Amplification",
            "Will add evidence-only follow-on notes. It will not retrieve credentials, exfiltrate data, or execute RCE.",
        )
        print("[stage 4] Impact Amplification")
        ImpactAmplifier().run(state, active_validation=args.active_validation)

        runtime_policy.checkpoint(
            "Stage 5 - Reports",
            "Will write per-finding reports for non-duplicate confirmed findings to %s." % args.reports,
        )
        print("[stage 5] Reports")
        finding_reports = ProgramReportWriter(args.reports).write_findings(state, policy)
        summary_report = ReportWriter(args.reports, AIAdvisor(args.ai_command)).write(state)

        runtime_policy.checkpoint(
            "Stage 6 - Submission Tracker",
            "Will log the run and generated report paths in %s. Manual platform submission remains outside the tool."
            % args.tracker,
        )
        print("[stage 6] Submission Tracker")
        tracker = SubmissionTracker(args.tracker)
        finding_ids = tracker.log_run(policy, state)
        if args.record_submission:
            prompt_submission_records(tracker, state, finding_ids)

        summary = heuristic_summary(state)
        memory.finish_hunt(hunt_id, summary)
        print("")
        print("Program workflow complete")
        print("Policy: %s" % policy.policy_url)
        print("Target: %s" % target)
        print("Scope: %s" % scope_path)
        print("Plan: %s" % plan_path)
        print("Live hosts: %s" % len(state.live_hosts))
        print("Findings: %s" % len(state.findings))
        print("Likely duplicates: %s" % len(duplicate_matches))
        print("Finding reports: %s" % len(finding_reports))
        print("Summary report: %s" % summary_report)
        print("Tracker: %s" % args.tracker)
        return 0
    except SentinelViolation as exc:
        memory.finish_hunt(hunt_id, "Stopped by policy: %s" % exc)
        exit_with_policy_error(exc)
    except KeyboardInterrupt:
        memory.finish_hunt(hunt_id, "Interrupted")
        print("Interrupted", file=sys.stderr)
        return 130


def choose_policy_target(policy: ProgramPolicy) -> str:
    roots = policy.root_targets or extract_root_targets(policy.in_scope)
    if not roots:
        return ""
    return normalize_domain(roots[0])


def prompt_submission_records(tracker: SubmissionTracker, state: HuntState, finding_ids: Dict[int, int]) -> None:
    for index, finding in enumerate(state.findings):
        if not finding.report_path or finding.likely_duplicate:
            continue
        print("")
        print("Submission record for: %s" % finding.title)
        try:
            report_url = input("Paste platform report URL after manual submission, or press Enter to skip: ").strip()
            if not report_url:
                continue
            report_id = input("Paste platform report ID, or press Enter to leave blank: ").strip()
        except EOFError:
            return
        tracker.record_submission(finding_ids[index], report_id, report_url)


def main(argv: Optional[Sequence[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    commands = {"autopilot", "memory", "program"}
    if argv and argv[0] not in commands and not argv[0].startswith("-"):
        argv = ["autopilot"] + list(argv)
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "memory":
        if not args.memory.exists():
            print("No memory observations yet.")
            return 0
        print(MemoryDB(args.memory).summarize())
        return 0
    if args.command == "program":
        return run_program(args)
    if args.command is None:
        parser.print_help()
        return 2
    return run_autopilot(args)


if __name__ == "__main__":
    raise SystemExit(main())
