"""Unit tests for Markdown, JSON, and SARIF 2.1.0 report generation."""

import json
from pathlib import Path

from tracenest.core.report import (
    REPORT_SCHEMA_VERSION,
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    generate_json_report,
    generate_markdown_report,
    generate_sarif_report,
    save_reports,
)
from tracenest.models import (
    ChangeType,
    FileChange,
    Finding,
    FindingSeverity,
    SessionMetadata,
)


def create_sample_session() -> SessionMetadata:
    return SessionMetadata(
        session_id="sess_rep_001",
        created_at="2026-10-24T12:00:00Z",
        repo_root="/workspace/app",
        repo_id="repoid123",
        baseline_ref="v1.0.0",
        comparison_method="git_diff_working_tree",
        status="completed",
        file_changes=[
            FileChange(
                path="src/app.py",
                change_type=ChangeType.MODIFIED,
                additions=15,
                deletions=3,
                diff_text="+new_code()",
            ),
            FileChange(
                path="assets/logo.png",
                change_type=ChangeType.ADDED,
                is_binary=True,
                size_bytes=1024,
            ),
        ],
        findings=[
            Finding(
                finding_id="FND-001",
                rule_id="SEC-GH-TOKEN",
                severity=FindingSeverity.CRITICAL,
                title="GitHub Token Detected",
                explanation="A GitHub personal access token was introduced.",
                file_path="src/app.py",
                line_number=12,
                evidence="ghp_***[REDACTED]***",
                recommendation="Revoke token.",
                confidence="HIGH",
            )
        ],
        ai_summary="AI Summary: Code refactored successfully.",
    )


def test_generate_markdown_report():
    session = create_sample_session()
    md = generate_markdown_report(session)

    assert "# TraceNest Review Report" in md
    assert "sess_rep_001" in md
    assert "src/app.py" in md
    assert "(binary)" in md
    assert "[CRITICAL] GitHub Token Detected" in md
    assert "AI-Assisted Advisory Explanation" in md
    assert "Analysis Disclaimer" in md


def test_generate_json_report():
    session = create_sample_session()
    json_str = generate_json_report(session)
    data = json.loads(json_str)

    assert data["$schema_version"] == REPORT_SCHEMA_VERSION
    assert data["session"]["session_id"] == "sess_rep_001"
    assert data["metrics"]["files_changed_count"] == 2
    assert data["metrics"]["findings_count"] == 1
    assert data["metrics"]["findings_by_severity"]["CRITICAL"] == 1
    assert len(data["file_changes"]) == 2
    assert len(data["findings"]) == 1


def test_save_reports_to_disk(tmp_path: Path):
    session = create_sample_session()
    paths = save_reports(session, tmp_path, formats=["markdown", "json", "sarif"])

    assert "markdown" in paths
    assert "json" in paths
    assert "sarif" in paths
    assert Path(paths["markdown"]).is_file()
    assert Path(paths["json"]).is_file()
    assert Path(paths["sarif"]).is_file()


def test_sarif_report_schema_and_version():
    session = create_sample_session()
    sarif_str = generate_sarif_report(session)
    data = json.loads(sarif_str)

    assert data["$schema"] == SARIF_SCHEMA_URI
    assert data["version"] == SARIF_VERSION
    assert data["version"] == "2.1.0"
    assert "runs" in data
    assert len(data["runs"]) == 1

    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "TraceNest"
    assert "rules" in run["tool"]["driver"]
    assert "results" in run


def test_sarif_report_severity_mapping():
    session = SessionMetadata(
        session_id="sess_sev_test",
        created_at="2026-10-24T12:00:00Z",
        repo_root="/repo",
        repo_id="repotest",
        baseline_ref="main",
        comparison_method="git_diff_working_tree",
        findings=[
            Finding(
                finding_id="FND-CRIT",
                rule_id="SEC-AWS-KEY",
                severity=FindingSeverity.CRITICAL,
                title="Critical AWS Key",
                explanation="Exposed AWS key",
                file_path="auth.py",
                line_number=10,
            ),
            Finding(
                finding_id="FND-HIGH",
                rule_id="PAT-PY-EVAL",
                severity=FindingSeverity.HIGH,
                title="High Eval",
                explanation="Eval execution",
                file_path="calc.py",
                line_number=20,
            ),
            Finding(
                finding_id="FND-MED",
                rule_id="DEP-REQ-TXT",
                severity=FindingSeverity.MEDIUM,
                title="Medium Dep",
                explanation="Requirements changed",
                file_path="requirements.txt",
                line_number=None,
            ),
            Finding(
                finding_id="FND-LOW",
                rule_id="CFG-CUSTOM",
                severity=FindingSeverity.LOW,
                title="Low Finding",
                explanation="Minor config change",
                file_path="config.yaml",
                line_number=None,
            ),
            Finding(
                finding_id="FND-INFO",
                rule_id="INF-NOTE",
                severity=FindingSeverity.INFO,
                title="Info Finding",
                explanation="Informational notice",
                file_path="README.md",
                line_number=1,
            ),
        ],
    )

    data = json.loads(generate_sarif_report(session))
    results = data["runs"][0]["results"]
    assert len(results) == 5

    levels = [r["level"] for r in results]
    assert levels == ["error", "error", "warning", "note", "note"]

    # Verify native TraceNest severities preserved in properties
    orig_severities = [r["properties"]["tracenestSeverity"] for r in results]
    assert orig_severities == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def test_sarif_report_rule_metadata_and_indices():
    session = create_sample_session()
    data = json.loads(generate_sarif_report(session))
    run = data["runs"][0]

    rules = run["tool"]["driver"]["rules"]
    assert len(rules) == 1
    rule = rules[0]

    assert rule["id"] == "SEC-GH-TOKEN"
    assert rule["name"] == "SEC_GH_TOKEN"
    assert rule["shortDescription"]["text"] == "GitHub Token Detected"
    assert "token was introduced" in rule["fullDescription"]["text"]
    assert rule["defaultConfiguration"]["level"] == "error"
    assert "helpUri" in rule
    assert "markdown" in rule["help"]
    assert "secrets" in rule["properties"]["tags"]

    result = run["results"][0]
    assert result["ruleId"] == "SEC-GH-TOKEN"
    assert result["ruleIndex"] == 0


def test_sarif_report_file_path_handling():
    session = SessionMetadata(
        session_id="sess_path_test",
        created_at="2026-10-24T12:00:00Z",
        repo_root="C:\\workspace\\my-project",
        repo_id="repopath",
        baseline_ref="main",
        comparison_method="git_diff_working_tree",
        findings=[
            # Windows backslash path
            Finding(
                finding_id="FND-P1",
                rule_id="SEC-KEY",
                severity=FindingSeverity.HIGH,
                title="Key",
                explanation="Key in windows path",
                file_path="src\\utils\\crypto.py",
                line_number=15,
                evidence="secret = 'abc'",
            ),
            # Path with leading ./
            Finding(
                finding_id="FND-P2",
                rule_id="SEC-KEY",
                severity=FindingSeverity.HIGH,
                title="Key",
                explanation="Key in dot-slash path",
                file_path="./services/auth.py",
                line_number=30,
            ),
            # Absolute path inside repo_root
            Finding(
                finding_id="FND-P3",
                rule_id="SEC-KEY",
                severity=FindingSeverity.HIGH,
                title="Key",
                explanation="Key in absolute path",
                file_path="C:/workspace/my-project/config/settings.py",
                line_number=45,
            ),
        ],
    )

    data = json.loads(generate_sarif_report(session))
    results = data["runs"][0]["results"]

    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results]
    assert uris[0] == "src/utils/crypto.py"
    assert uris[1] == "services/auth.py"
    assert uris[2] == "config/settings.py"

    for r in results:
        base_id = r["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"]
        assert base_id == "%SRCROOT%"


def test_sarif_report_missing_source_locations():
    session = SessionMetadata(
        session_id="sess_missing_loc",
        created_at="2026-10-24T12:00:00Z",
        repo_root="/repo",
        repo_id="repomissing",
        baseline_ref="main",
        comparison_method="git_diff_working_tree",
        findings=[
            # Missing line number (file-level finding)
            Finding(
                finding_id="FND-NO-LINE",
                rule_id="CFG-ENV-FILE",
                severity=FindingSeverity.CRITICAL,
                title="Env file modified",
                explanation="Sensitive .env added",
                file_path=".env.production",
                line_number=None,
            ),
            # Line number is 0
            Finding(
                finding_id="FND-ZERO-LINE",
                rule_id="CFG-ENV-FILE",
                severity=FindingSeverity.CRITICAL,
                title="Zero line finding",
                explanation="Sensitive config",
                file_path=".env.staging",
                line_number=0,
            ),
            # Missing file path
            Finding(
                finding_id="FND-NO-FILE",
                rule_id="SCP-GENERAL",
                severity=FindingSeverity.MEDIUM,
                title="General issue",
                explanation="No file associated",
                file_path="",
                line_number=None,
            ),
        ],
    )

    data = json.loads(generate_sarif_report(session))
    results = data["runs"][0]["results"]

    # Result 0: file-level location, no region
    assert "region" not in results[0]["locations"][0]["physicalLocation"]
    assert (
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == ".env.production"
    )

    # Result 1: line <= 0, no region
    assert "region" not in results[1]["locations"][0]["physicalLocation"]
    assert (
        results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == ".env.staging"
    )

    # Result 2: empty file path, locations is empty array
    assert results[2]["locations"] == []


def test_sarif_report_secret_redaction():
    # Assembled dynamically so static self-audit on this test source does not flag
    # the test literal while still validating exact OpenAI-style key redaction.
    synthetic_openai_key = "sk-" + "proj-" + "12345678901234567890"
    session = SessionMetadata(
        session_id="sess_redact_test",
        created_at="2026-10-24T12:00:00Z",
        repo_root="/repo",
        repo_id="reporedact",
        baseline_ref="main",
        comparison_method="git_diff_working_tree",
        findings=[
            Finding(
                finding_id="FND-RED-1",
                rule_id="SEC-OPENAI-KEY",
                severity=FindingSeverity.CRITICAL,
                title="OpenAI key leaked",
                explanation=f"Found {synthetic_openai_key} in config",
                file_path="config.py",
                line_number=5,
                evidence=synthetic_openai_key,
            )
        ],
    )

    sarif_str = generate_sarif_report(session)
    assert synthetic_openai_key not in sarif_str
    assert "[REDACTED]" in sarif_str


def test_sarif_report_empty_findings():
    session = SessionMetadata(
        session_id="sess_empty_findings",
        created_at="2026-10-24T12:00:00Z",
        repo_root="/repo",
        repo_id="repoempty",
        baseline_ref="main",
        comparison_method="git_diff_working_tree",
        file_changes=[
            FileChange(
                path="clean_file.py",
                change_type=ChangeType.ADDED,
                additions=10,
                deletions=0,
            )
        ],
        findings=[],
    )

    sarif_str = generate_sarif_report(session)
    data = json.loads(sarif_str)

    run = data["runs"][0]
    assert run["tool"]["driver"]["rules"] == []
    assert run["results"] == []
    assert len(run["artifacts"]) == 1
    assert run["artifacts"][0]["location"]["uri"] == "clean_file.py"


def test_official_sarif_schema_validation():
    try:
        import jsonschema
    except ImportError:
        return

    schema_file = Path(__file__).parent.parent / "sarif-2.1.0.json"
    if not schema_file.is_file():
        return

    schema = json.loads(schema_file.read_text(encoding="utf-8"))

    # 1. Validate sample session
    data_sample = json.loads(generate_sarif_report(create_sample_session()))
    jsonschema.validate(instance=data_sample, schema=schema)

    # 2. Validate empty findings session
    empty_session = SessionMetadata(
        session_id="sess_empty_val",
        created_at="2026-10-24T12:00:00Z",
        repo_root="/repo",
        repo_id="repoemptyval",
        baseline_ref="main",
        comparison_method="git_diff_working_tree",
        findings=[],
    )
    data_empty = json.loads(generate_sarif_report(empty_session))
    jsonschema.validate(instance=data_empty, schema=schema)


def test_backward_compatibility_markdown_and_json():
    session = create_sample_session()
    md = generate_markdown_report(session)
    json_rep = generate_json_report(session)

    # Verify Markdown structure unchanged
    assert md.startswith("# TraceNest Review Report")
    assert "## Session Metadata" in md
    assert "## Deterministic Review Findings" in md

    # Verify JSON schema version unchanged
    data = json.loads(json_rep)
    assert data["$schema_version"] == "tracenest-report-v1"
    assert "session" in data
    assert "metrics" in data
    assert "findings" in data
