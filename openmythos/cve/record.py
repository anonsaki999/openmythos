"""Build and validate CVE Record Format 5.1 reporter drafts."""

from __future__ import annotations

import json
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from openmythos.llm.client import LLMClient
from openmythos.llm.prompts import CVE_RECORD_SYSTEM, CVE_RECORD_USER_TMPL


@dataclass
class FindingInput:
    """Normalized vulnerability context collected from a completed session."""

    title: str
    summary: str
    evidence: str = ""
    affected_vendor: str = ""
    affected_product: str = ""
    affected_versions: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    target: str = ""


@dataclass
class ReporterInfo:
    """Reporter identity included in generation context and provider metadata."""

    name: str = ""
    org: str = ""


def _versions(values: list[str]) -> list[dict]:
    cleaned = [str(value).strip() for value in values if str(value).strip()]
    return [{"version": value, "status": "affected"} for value in cleaned] or [
        {"version": "unknown", "status": "affected"}
    ]


def _normalize_cna(cna: dict, finding: FindingInput) -> dict:
    """Fill safe structural defaults without inventing vulnerability facts."""
    result = dict(cna)
    result.setdefault("title", finding.title or "Security vulnerability report")
    result.setdefault("descriptions", [{"lang": "en", "value": finding.summary}])
    result.setdefault(
        "affected",
        [{
            "vendor": finding.affected_vendor or "n/a",
            "product": finding.affected_product or finding.target or "n/a",
            "versions": _versions(finding.affected_versions),
        }],
    )
    result.setdefault(
        "problemTypes",
        [{"descriptions": [{
            "lang": "en",
            "cweId": "CWE-Unknown",
            "description": "Unclassified vulnerability",
            "type": "CWE",
        }]}],
    )
    if finding.references and not result.get("references"):
        result["references"] = [{"url": url} for url in finding.references]
    else:
        result.setdefault("references", [])
    return result


async def build_cve_record(
    llm: LLMClient,
    finding: FindingInput,
    reporter: ReporterInfo,
) -> dict:
    """Use an LLM to produce CNA content and wrap it in a fixed 5.1 record."""
    prompt = CVE_RECORD_USER_TMPL.format(
        finding=json.dumps(asdict(finding), ensure_ascii=False, indent=2),
        reporter=json.dumps(asdict(reporter), ensure_ascii=False, indent=2),
    )
    cna = await llm.complete_json(prompt, system=CVE_RECORD_SYSTEM)
    if not isinstance(cna, dict) or not cna:
        raise ValueError(
            "CVE generation failed: the model did not return a JSON object; "
            "retry or provide more finding information."
        )

    # The model supplies content; code owns the record envelope and identity fields.
    for key in ("cveMetadata", "containers", "dataType", "dataVersion", "cveId", "providerMetadata"):
        cna.pop(key, None)
    cna = _normalize_cna(cna, finding)
    cna["providerMetadata"] = {"orgId": reporter.org or "n/a"}
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1",
        "cveMetadata": {"state": "PUBLISHED"},
        "containers": {"cna": cna},
    }


def _minimal_validation(record: dict) -> list[str]:
    errors: list[str] = []
    if not isinstance(record, dict):
        return ["record must be a JSON object"]
    if record.get("dataType") != "CVE_RECORD":
        errors.append("dataType must be CVE_RECORD")
    if record.get("dataVersion") != "5.1":
        errors.append("dataVersion must be 5.1")
    cna = record.get("containers", {}).get("cna", {})
    if not isinstance(cna, dict):
        return errors + ["containers.cna must be an object"]
    for name in ("descriptions", "affected", "problemTypes"):
        if not isinstance(cna.get(name), list) or not cna[name]:
            errors.append(f"containers.cna.{name} must be a non-empty array")
    return errors


def validate_record(record: dict) -> list[str]:
    """Return schema errors, falling back to built-in required-field checks."""
    fallback_errors = _minimal_validation(record)
    if fallback_errors:
        return fallback_errors
    try:
        import jsonschema
    except ImportError:
        return []

    schema_paths = (
        Path(__file__).parents[2] / "docs" / "cve-record.schema.json",
        Path(sys.prefix) / "share" / "openmythos" / "docs" / "cve-record.schema.json",
    )
    schema_path = next((path for path in schema_paths if path.is_file()), None)
    if schema_path is None:
        # Installed distributions without data files still retain safe minimal validation.
        return []
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        validator = jsonschema.Draft202012Validator(schema)
        errors = sorted(validator.iter_errors(record), key=lambda error: list(error.path))
        return [
            f"{'.'.join(str(part) for part in error.absolute_path) or '$'}: {error.message}"
            for error in errors
        ]
    except (OSError, ValueError) as exc:
        return [f"unable to load bundled CVE schema: {exc}"]


def save_record(record: dict, output_dir: Path) -> Path:
    """Save a reporter draft below ``<output_dir>/cve`` and return its path."""
    title = str(record.get("containers", {}).get("cna", {}).get("title", "draft"))
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:48] or "draft"
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    directory = Path(output_dir).expanduser() / "cve"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"CVE-DRAFT-{slug}-{timestamp}.json"
    path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path
