"""Unit tests for GitHub Action integration runner."""

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

# Ensure scripts directory is on sys.path for test import
SCRIPTS_DIR = Path(__file__).resolve().parent.parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import action_runner  # noqa: E402

from tracenest.models import (  # noqa: E402
    ChangeType,
    FileChange,
    Finding,
    FindingSeverity,
    SessionMetadata,
)


@pytest.fixture(autouse=True)
def clean_github_actions_env(monkeypatch):
    """Isolate action runner tests from inherited GitHub Actions runner variables."""
    for var in [
        "INPUT_BASELINE",
        "INPUT_FAIL_ON_SEVERITY",
        "INPUT_SARIF_FILE",
        "INPUT_PATH",
        "INPUT_COMMENT_SUMMARY",
        "INPUT_GITHUB_TOKEN",
        "GITHUB_EVENT_PATH",
        "GITHUB_BASE_REF",
        "GITHUB_OUTPUT",
        "GITHUB_STEP_SUMMARY",
        "GITHUB_API_URL",
    ]:
        monkeypatch.delenv(var, raising=False)


def test_get_action_inputs_defaults(monkeypatch):
    for key in [
        "INPUT_BASELINE",
        "INPUT_FAIL_ON_SEVERITY",
        "INPUT_SARIF_FILE",
        "INPUT_PATH",
        "INPUT_COMMENT_SUMMARY",
        "INPUT_GITHUB_TOKEN",
    ]:
        monkeypatch.delenv(key, raising=False)

    inputs = action_runner.get_action_inputs()
    assert inputs["baseline"] == ""
    assert inputs["fail_on_severity"] == "CRITICAL"
    assert inputs["sarif_file"] == "tracenest-report.sarif"
    assert inputs["path"] == "."
    assert inputs["comment_summary"] == "false"
    assert inputs["github_token"] == ""


def test_get_action_inputs_custom(monkeypatch):
    monkeypatch.setenv("INPUT_BASELINE", "origin/main")
    monkeypatch.setenv("INPUT_FAIL_ON_SEVERITY", "HIGH")
    monkeypatch.setenv("INPUT_SARIF_FILE", "custom.sarif")
    monkeypatch.setenv("INPUT_PATH", "subdir")
    monkeypatch.setenv("INPUT_COMMENT_SUMMARY", "true")
    monkeypatch.setenv("INPUT_GITHUB_TOKEN", "ghp_secret_token_123")

    inputs = action_runner.get_action_inputs()
    assert inputs["baseline"] == "origin/main"
    assert inputs["fail_on_severity"] == "HIGH"
    assert inputs["sarif_file"] == "custom.sarif"
    assert inputs["path"] == "subdir"
    assert inputs["comment_summary"] == "true"
    assert inputs["github_token"] == "ghp_secret_token_123"


def test_resolve_pr_baseline_from_input(temp_git_repo: Path):
    inputs = {"baseline": "v0.1.0"}
    res = action_runner.resolve_pr_baseline(inputs, temp_git_repo)
    assert res == "v0.1.0"


def test_resolve_pr_baseline_from_event_json(temp_git_repo: Path, tmp_path: Path, monkeypatch):
    event_file = tmp_path / "event.json"
    event_file.write_text(
        json.dumps({"pull_request": {"base": {"sha": "1234567890abcdef1234567890abcdef12345678"}}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_file))

    inputs = {"baseline": ""}
    res = action_runner.resolve_pr_baseline(inputs, temp_git_repo)
    assert res == "1234567890abcdef1234567890abcdef12345678"


def test_resolve_pr_baseline_from_github_base_ref(temp_git_repo: Path, monkeypatch):
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    monkeypatch.setenv("GITHUB_BASE_REF", "feature-base")

    inputs = {"baseline": ""}
    res = action_runner.resolve_pr_baseline(inputs, temp_git_repo)
    assert res == "origin/feature-base"


def test_ensure_git_baseline_available(temp_git_repo: Path):
    # HEAD is a valid ref in temp_git_repo
    assert action_runner.ensure_git_baseline_available("HEAD", temp_git_repo) is True

    # Nonexistent ref returns False
    assert (
        action_runner.ensure_git_baseline_available("nonexistent_ref_9999", temp_git_repo) is False
    )


def test_format_step_summary_structure():
    session = SessionMetadata(
        session_id="sess_test_123",
        created_at="2026-11-22T00:00:00Z",
        repo_root="/repo",
        repo_id="repo123",
        baseline_ref="origin/main",
        comparison_method="git_diff_working_tree",
        file_changes=[
            FileChange(
                path="auth.py",
                change_type=ChangeType.MODIFIED,
                additions=10,
                deletions=2,
            )
        ],
        findings=[
            Finding(
                finding_id="fnd_1",
                rule_id="SEC-001",
                title="Hardcoded Secret",
                severity=FindingSeverity.CRITICAL,
                file_path="auth.py",
                line_number=5,
                explanation="Detected secret token in code",
                evidence="+ token = 'REDACTED'",
                recommendation="Use env vars",
            )
        ],
    )

    summary = action_runner.format_step_summary(
        session=session,
        review_status="failed",
        fail_on="CRITICAL",
        violating_count=1,
    )

    assert "# 🦅 TraceNest AI Code Audit" in summary
    assert "❌ Failed" in summary
    assert "`sess_test_123`" in summary
    assert "`origin/main`" in summary
    assert "auth.py" in summary
    assert "SEC-001" in summary
    assert "Hardcoded Secret" in summary
    assert "+ token = 'REDACTED'" in summary
    assert "Use env vars" in summary


def test_write_github_output(tmp_path: Path, monkeypatch):
    out_file = tmp_path / "github_output.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))

    action_runner.write_github_output(
        {
            "findings-count": 3,
            "review-status": "passed",
        }
    )

    content = out_file.read_text(encoding="utf-8")
    assert "findings-count=3\n" in content
    assert "review-status=passed\n" in content


def test_write_step_summary(tmp_path: Path, monkeypatch):
    summary_file = tmp_path / "step_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    action_runner.write_step_summary("# Hello Summary")

    content = summary_file.read_text(encoding="utf-8")
    assert "# Hello Summary\n" in content


def test_post_pr_comment_fork_security_guard(tmp_path: Path, monkeypatch, capsys):
    event_file = tmp_path / "event.json"
    event_file.write_text(
        json.dumps(
            {
                "pull_request": {
                    "head": {"repo": {"full_name": "contributor/TraceNest"}},
                    "base": {"repo": {"full_name": "SultanGun/TraceNest"}},
                    "comments_url": "https://api.github.com/repos/SultanGun/TraceNest/issues/1/comments",
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_file))

    inputs = {
        "comment_summary": "true",
        "github_token": "ghp_mock_token_123",
    }

    # Should detect fork and skip posting without calling httpx
    with patch("httpx.post") as mock_post:
        action_runner.post_pr_comment_if_safe(inputs, "summary")
        mock_post.assert_not_called()

    captured = capsys.readouterr()
    assert "pull request is from a fork repository" in captured.err


def test_run_action_end_to_end_pass(temp_git_repo: Path, tmp_path: Path, monkeypatch):
    out_file = tmp_path / "github_output.txt"
    summary_file = tmp_path / "step_summary.md"
    sarif_file = temp_git_repo / "sarif_report.sarif"

    monkeypatch.setenv("INPUT_PATH", str(temp_git_repo))
    monkeypatch.setenv("INPUT_FAIL_ON_SEVERITY", "CRITICAL")
    monkeypatch.setenv("INPUT_SARIF_FILE", str(sarif_file))
    monkeypatch.setenv("INPUT_COMMENT_SUMMARY", "false")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))
    monkeypatch.delenv("INPUT_BASELINE", raising=False)
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)

    # Initialize TraceNest in repo
    from typer.testing import CliRunner

    from tracenest.cli import app

    CliRunner().invoke(app, ["init", "--path", str(temp_git_repo)])

    # Introduce a clean change (no security findings)
    (temp_git_repo / "clean.py").write_text("x = 42\n", encoding="utf-8")

    code = action_runner.run_action()
    assert code == 0

    assert sarif_file.is_file()
    assert "review-status=passed" in out_file.read_text(encoding="utf-8")
    assert "✅ Passed" in summary_file.read_text(encoding="utf-8")


def test_run_action_end_to_end_fail_on_threshold(temp_git_repo: Path, tmp_path: Path, monkeypatch):
    out_file = tmp_path / "github_output.txt"
    summary_file = tmp_path / "step_summary.md"
    sarif_file = temp_git_repo / "sarif_report.sarif"

    monkeypatch.setenv("INPUT_PATH", str(temp_git_repo))
    monkeypatch.setenv("INPUT_FAIL_ON_SEVERITY", "CRITICAL")
    monkeypatch.setenv("INPUT_SARIF_FILE", str(sarif_file))
    monkeypatch.setenv("INPUT_COMMENT_SUMMARY", "false")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))
    monkeypatch.delenv("INPUT_BASELINE", raising=False)
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)

    from typer.testing import CliRunner

    from tracenest.cli import app

    CliRunner().invoke(app, ["init", "--path", str(temp_git_repo)])

    # Introduce synthetic credential assembled at runtime so static self-audit
    # on this test file does not falsely flag the fixture literal while still
    # verifying exact runtime detection and redaction.
    synthetic_aws_key = "AKIA" + "1234567890ABCDEF"
    (temp_git_repo / "keys.py").write_text(
        f'AWS_SECRET = "{synthetic_aws_key}"\n', encoding="utf-8"
    )

    code = action_runner.run_action()
    assert code == 1

    assert sarif_file.is_file()
    assert "review-status=failed" in out_file.read_text(encoding="utf-8")
    assert "❌ Failed" in summary_file.read_text(encoding="utf-8")


def test_run_action_missing_baseline_fails_explicitly(
    temp_git_repo: Path, tmp_path: Path, monkeypatch
):
    out_file = tmp_path / "github_output.txt"
    summary_file = tmp_path / "step_summary.md"

    monkeypatch.setenv("INPUT_PATH", str(temp_git_repo))
    monkeypatch.setenv("INPUT_BASELINE", "nonexistent_base_commit_abc")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    code = action_runner.run_action()
    assert code == 1

    summary_text = summary_file.read_text(encoding="utf-8")
    assert "could not be resolved in Git history" in summary_text
    assert "fetch-depth: 0" in summary_text


def test_ensure_git_baseline_rejects_flags(temp_git_repo: Path):
    assert (
        action_runner.ensure_git_baseline_available("--upload-pack=calc.exe", temp_git_repo)
        is False
    )
    assert action_runner.ensure_git_baseline_available("-f", temp_git_repo) is False


def test_format_step_summary_sanitizes_pipes_and_backticks():
    session = SessionMetadata(
        session_id="sess_test_pipe",
        created_at="2026-11-22T00:00:00Z",
        repo_root="/repo",
        repo_id="repo123",
        baseline_ref="feature|pipe|branch",
        comparison_method="git_diff_working_tree",
        file_changes=[
            FileChange(
                path="path|with|pipe.py",
                old_path="old|path.py",
                change_type=ChangeType.RENAMED,
                additions=1,
                deletions=1,
            )
        ],
        findings=[
            Finding(
                finding_id="fnd_pipe",
                rule_id="SEC-001|INJ",
                title="Title|with|pipes",
                severity=FindingSeverity.HIGH,
                file_path="path|with|pipe.py",
                line_number=10,
                explanation="Explanation text",
                evidence="some ``` code block",
                recommendation="Fix it",
            )
        ],
    )

    summary = action_runner.format_step_summary(
        session=session,
        review_status="passed",
        fail_on="CRITICAL",
        violating_count=0,
    )

    # Pipes should be escaped in tables
    assert "path\\|with\\|pipe.py" in summary
    assert "feature\\|pipe\\|branch" in summary
    assert "Title\\|with\\|pipes" in summary
    # Code block backticks in evidence should be replaced
    assert "```" not in summary[summary.find("Evidence (redacted):") + 25 : summary.rfind("```")]


def test_post_pr_comment_deleted_fork(tmp_path: Path, monkeypatch, capsys):
    event_file = tmp_path / "event.json"
    event_file.write_text(
        json.dumps(
            {
                "pull_request": {
                    "head": {"repo": None},  # Deleted fork
                    "base": {"repo": {"full_name": "SultanGun/TraceNest"}},
                    "comments_url": "https://api.github.com/repos/SultanGun/TraceNest/issues/1/comments",
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_file))

    inputs = {"comment_summary": "true", "github_token": "ghp_mock"}
    with patch("httpx.post") as mock_post:
        action_runner.post_pr_comment_if_safe(inputs, "summary")
        mock_post.assert_not_called()

    captured = capsys.readouterr()
    assert "pull request is from a fork repository" in captured.err


def test_post_pr_comment_ssrf_protection(tmp_path: Path, monkeypatch, capsys):
    event_file = tmp_path / "event.json"
    event_file.write_text(
        json.dumps(
            {
                "pull_request": {
                    "head": {"repo": {"full_name": "SultanGun/TraceNest"}},
                    "base": {"repo": {"full_name": "SultanGun/TraceNest"}},
                    "comments_url": "https://evil-attacker.com/steal-token",
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_file))

    inputs = {"comment_summary": "true", "github_token": "ghp_mock"}
    with patch("httpx.post") as mock_post:
        action_runner.post_pr_comment_if_safe(inputs, "summary")
        mock_post.assert_not_called()

    captured = capsys.readouterr()
    assert "Untrusted PR comments URL" in captured.err


def test_run_action_rejects_sarif_path_traversal(
    temp_git_repo: Path, tmp_path: Path, monkeypatch, capsys
):
    monkeypatch.setenv("INPUT_PATH", str(temp_git_repo))
    monkeypatch.setenv("INPUT_SARIF_FILE", "../../outside.sarif")
    monkeypatch.setenv("INPUT_FAIL_ON_SEVERITY", "CRITICAL")
    monkeypatch.setenv("INPUT_COMMENT_SUMMARY", "false")
    monkeypatch.delenv("INPUT_BASELINE", raising=False)
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)

    from typer.testing import CliRunner

    from tracenest.cli import app

    CliRunner().invoke(app, ["init", "--path", str(temp_git_repo)])

    code = action_runner.run_action()
    assert code == 1
    captured = capsys.readouterr()
    assert "escapes repository root" in captured.err


def test_run_action_rejects_flag_baseline(temp_git_repo: Path, monkeypatch, capsys):
    monkeypatch.setenv("INPUT_PATH", str(temp_git_repo))
    monkeypatch.setenv("INPUT_BASELINE", "--upload-pack=evil")
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)

    code = action_runner.run_action()
    assert code == 1
    captured = capsys.readouterr()
    assert "leading dash" in captured.err


def test_write_github_output_sanitizes_newlines(tmp_path: Path, monkeypatch):
    out_file = tmp_path / "github_output.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))

    action_runner.write_github_output({"sarif-file": "report.sarif\ninjected=evil"})

    content = out_file.read_text(encoding="utf-8")
    lines = content.strip().splitlines()
    assert len(lines) == 1
    assert lines[0] == "sarif-file=report.sarif injected=evil"


def test_ensure_git_baseline_shallow_fetch_success(tmp_path: Path, monkeypatch):
    import subprocess

    remote = tmp_path / "remote.git"
    seed = tmp_path / "seed"
    shallow = tmp_path / "shallow"

    subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True)
    subprocess.run(["git", "clone", str(remote), str(seed)], check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=seed, check=True)
    subprocess.run(["git", "config", "user.email", "t@t.com"], cwd=seed, check=True)
    (seed / "a.txt").write_text("1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=seed, check=True)
    subprocess.run(["git", "commit", "-m", "c1"], cwd=seed, check=True, capture_output=True)
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=seed, text=True).strip()

    (seed / "a.txt").write_text("2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=seed, check=True)
    subprocess.run(["git", "commit", "-m", "c2"], cwd=seed, check=True, capture_output=True)
    subprocess.run(
        ["git", "push", "-u", "origin", "HEAD:main"], cwd=seed, check=True, capture_output=True
    )

    subprocess.run(
        [
            "git",
            "clone",
            "--depth=1",
            "--branch",
            "main",
            f"file:///{remote.as_posix()}",
            str(shallow),
        ],
        check=True,
        capture_output=True,
    )
    monkeypatch.setenv("GITHUB_BASE_REF", "main")

    assert action_runner.ensure_git_baseline_available(base_sha, shallow) is True


def test_inherited_github_base_ref_does_not_contaminate_isolated_tests(temp_git_repo: Path):
    """Verify autouse clean_github_actions_env prevents runner GITHUB_BASE_REF leakage."""
    inputs = action_runner.get_action_inputs()
    assert action_runner.resolve_pr_baseline(inputs, temp_git_repo) is None
