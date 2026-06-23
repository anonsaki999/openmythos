"""Submit reporter drafts as GitHub private security advisories."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import requests


@dataclass
class SubmitResult:
    ok: bool
    ghsa_id: str = ""
    advisory_url: str = ""
    cve_requested: bool = False
    message: str = ""
    target_url: str = ""
    payload: dict[str, Any] = field(default_factory=dict)


def severity_from_score(score: float) -> str:
    """Map CVSS base score to GitHub's advisory severity names."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _first(items: Any) -> dict:
    return items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else {}


class GitHubAdvisorySubmitter:
    """Create a draft repository advisory and optionally request a CVE ID."""

    api_root = "https://api.github.com"

    def __init__(self, token: str, repo: str) -> None:
        if len(repo.split("/")) != 2 or not all(repo.split("/")):
            raise ValueError("repo must use the owner/name format")
        self.token = token
        self.repo = repo
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _payload(self, record: dict) -> dict:
        cna = record.get("containers", {}).get("cna", {})
        description = _first(cna.get("descriptions")).get("value", "")
        affected = _first(cna.get("affected"))
        versions = affected.get("versions", []) if isinstance(affected, dict) else []
        version_range = ", ".join(
            str(item.get("version", "")) for item in versions if isinstance(item, dict) and item.get("version")
        ) or "unknown"

        cvss = {}
        for metric in cna.get("metrics", []):
            if isinstance(metric, dict) and isinstance(metric.get("cvssV3_1"), dict):
                cvss = metric["cvssV3_1"]
                break
        try:
            score = float(cvss.get("baseScore", 0))
        except (TypeError, ValueError):
            score = 0.0

        cwe_ids: list[str] = []
        for group in cna.get("problemTypes", []):
            for item in group.get("descriptions", []) if isinstance(group, dict) else []:
                cwe_id = item.get("cweId", "") if isinstance(item, dict) else ""
                if cwe_id and cwe_id != "CWE-Unknown" and cwe_id not in cwe_ids:
                    cwe_ids.append(cwe_id)

        return {
            "summary": str(cna.get("title", "Security vulnerability"))[:200],
            "description": description,
            "severity": severity_from_score(score),
            "cve_id": None,
            "vulnerabilities": [{
                "package": {"ecosystem": "other", "name": affected.get("product", "n/a")},
                "vulnerable_version_range": version_range,
            }],
            "cwe_ids": cwe_ids,
        }

    @staticmethod
    def _error_message(status: int, detail: str = "") -> str:
        hints = {
            401: "GitHub token is invalid or expired",
            403: "GitHub token lacks Repository security advisories write permission",
            404: "repository was not found or is not accessible",
        }
        return f"{hints.get(status, f'GitHub API returned HTTP {status}')}{f': {detail}' if detail else ''}"

    def submit(
        self,
        record: dict,
        *,
        request_cve: bool = True,
        dry_run: bool = False,
    ) -> SubmitResult:
        """Submit an advisory, converting network and permission failures to results."""
        advisory_url = f"{self.api_root}/repos/{self.repo}/security-advisories"
        payload = self._payload(record)
        if dry_run:
            return SubmitResult(
                ok=True,
                message="Dry run only; no GitHub request was sent.",
                target_url=advisory_url,
                payload=payload,
            )
        if not self.token:
            return SubmitResult(ok=False, message="A GitHub token is required for submission.")

        try:
            probe = requests.get(
                f"{self.api_root}/repos/{self.repo}", headers=self.headers, timeout=20
            )
            if probe.status_code != 200:
                return SubmitResult(ok=False, message=self._error_message(probe.status_code))
            response = requests.post(advisory_url, headers=self.headers, json=payload, timeout=30)
            if response.status_code not in (200, 201):
                detail = response.text[:300]
                return SubmitResult(ok=False, message=self._error_message(response.status_code, detail))
            body = response.json()
            ghsa_id = body.get("ghsa_id", "")
            html_url = body.get("html_url", "")
            requested = False
            message = "Draft GitHub security advisory created."
            if request_cve:
                cve_response = requests.post(
                    f"{advisory_url}/{ghsa_id}/cve", headers=self.headers, timeout=30
                )
                if cve_response.status_code not in (200, 201, 202, 204):
                    return SubmitResult(
                        ok=False,
                        ghsa_id=ghsa_id,
                        advisory_url=html_url,
                        message=("Advisory was created, but the CVE request failed: "
                                 + self._error_message(cve_response.status_code, cve_response.text[:300])),
                    )
                requested = True
                message += " CVE allocation was requested and is pending GitHub CNA processing."
            return SubmitResult(True, ghsa_id, html_url, requested, message)
        except requests.RequestException as exc:
            return SubmitResult(ok=False, message=f"GitHub network error: {exc}")
