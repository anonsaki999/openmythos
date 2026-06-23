import asyncio
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from openmythos.agent.memory import SessionMemory
from openmythos.cli import main
from openmythos.cve import (
    FindingInput,
    GitHubAdvisorySubmitter,
    ReporterInfo,
    build_cve_record,
    save_record,
    validate_record,
)
from openmythos.cve.submit import severity_from_score


def valid_cna():
    return {
        "title": "SQL injection in Acme WebApp",
        "descriptions": [{"lang": "en", "value": "An unauthenticated SQL injection exists."}],
        "affected": [{
            "vendor": "Acme",
            "product": "WebApp",
            "versions": [{"version": "1.2", "status": "affected"}],
        }],
        "problemTypes": [{"descriptions": [{
            "lang": "en", "cweId": "CWE-89", "description": "SQL Injection", "type": "CWE",
        }]}],
        "metrics": [{"cvssV3_1": {
            "version": "3.1", "baseScore": 9.8,
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        }}],
        "references": [{"url": "https://example.test/advisory"}],
    }


def valid_record():
    cna = valid_cna()
    cna["providerMetadata"] = {"orgId": "reporter-org"}
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1",
        "cveMetadata": {"state": "PUBLISHED"},
        "containers": {"cna": cna},
    }


def test_validate_record_accepts_valid_and_rejects_required_fields():
    assert validate_record(valid_record()) == []
    for key in ("descriptions", "affected", "problemTypes"):
        record = valid_record()
        del record["containers"]["cna"][key]
        assert any(key in error for error in validate_record(record))


@pytest.mark.parametrize(
    ("score", "expected"),
    [(9.8, "critical"), (7.0, "high"), (4.0, "medium"), (1.0, "low")],
)
def test_cvss_severity_mapping(score, expected):
    assert severity_from_score(score) == expected


def test_build_cve_record_owns_envelope_and_omits_cve_id():
    class FakeLLM:
        async def complete_json(self, prompt, system=""):
            assert "FINDING" in prompt
            assert system
            data = valid_cna()
            data["cveId"] = "CVE-DO-NOT-KEEP"
            return data

    record = asyncio.run(
        build_cve_record(
            FakeLLM(),
            FindingInput("SQL injection", "A SQL injection exists", target="Acme WebApp"),
            ReporterInfo("Researcher", "reporter-org"),
        )
    )
    assert record["dataType"] == "CVE_RECORD"
    assert record["dataVersion"] == "5.1"
    assert record["cveMetadata"] == {"state": "PUBLISHED"}
    assert "cveId" not in record["cveMetadata"]
    assert "cveId" not in record["containers"]["cna"]
    assert record["containers"]["cna"]["providerMetadata"]["orgId"] == "reporter-org"


def test_build_cve_record_rejects_empty_model_result():
    class FakeLLM:
        async def complete_json(self, prompt, system=""):
            return {}

    with pytest.raises(ValueError, match="generation failed"):
        asyncio.run(build_cve_record(FakeLLM(), FindingInput("x", "y"), ReporterInfo()))


def test_save_record_uses_cve_subdirectory(tmp_path: Path):
    path = save_record(valid_record(), tmp_path)
    assert path.parent == tmp_path / "cve"
    assert path.name.startswith("CVE-DRAFT-sql-injection-in-acme-webapp-")
    assert json.loads(path.read_text(encoding="utf-8"))["dataVersion"] == "5.1"


def test_submit_dry_run_maps_payload_without_network():
    submitter = GitHubAdvisorySubmitter("secret-token", "owner/repo")
    with patch("openmythos.cve.submit.requests.get") as get, patch(
        "openmythos.cve.submit.requests.post"
    ) as post:
        result = submitter.submit(valid_record(), dry_run=True)
    assert result.ok
    assert result.target_url.endswith("/repos/owner/repo/security-advisories")
    assert result.payload["severity"] == "critical"
    assert result.payload["cwe_ids"] == ["CWE-89"]
    assert result.payload["vulnerabilities"][0]["package"]["name"] == "WebApp"
    get.assert_not_called()
    post.assert_not_called()


def test_cli_submit_defaults_to_dry_run(tmp_path: Path):
    record_path = tmp_path / "record.json"
    record_path.write_text(json.dumps(valid_record()), encoding="utf-8")
    with patch("openmythos.cve.submit.requests.get") as get, patch(
        "openmythos.cve.submit.requests.post"
    ) as post:
        result = CliRunner().invoke(
            main, ["cve", "submit", str(record_path), "--repo", "owner/repo"]
        )
    assert result.exit_code == 0, result.output
    assert "Dry run only" in result.output
    get.assert_not_called()
    post.assert_not_called()


def test_session_memory_persists_optional_final_report(tmp_path: Path):
    memory = SessionMemory("abc", tmp_path)
    report = {"report": "finding", "evidence": "proof"}
    path = memory.save({"target": "example"}, report)
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["final_report"] == report
