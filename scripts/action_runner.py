"""GitHub Action entry point and execution runner for TraceNest.

Runs within GitHub Actions runners to audit Pull Requests, export SARIF reports,
render Step Summaries, set Action step outputs, and manage PR comments.
"""

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from tracenest.config import load_config
from tracenest.core.diff import is_path_safe
from tracenest.core.report import generate_sarif_report
from tracenest.core.sessions import create_review_session
from tracenest.core.snapshots import is_git_shallow, resolve_git_ref, run_git_command
from tracenest.exceptions import GitError, SnapshotNotFoundError
from tracenest.models import FindingSeverity, SessionMetadata
from tracenest.storage.database import Database, ensure_storage_dir

SEVERITY_RANKS = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
    "NONE": 999,
}


def get_action_inputs() -> Dict[str, str]:
    """Read inputs provided by the composite action environment."""
    return {
        "baseline": os.environ.get("INPUT_BASELINE", "").strip(),
        "fail_on_severity": os.environ.get("INPUT_FAIL_ON_SEVERITY", "CRITICAL").upper().strip(),
        "sarif_file": os.environ.get("INPUT_SARIF_FILE", "tracenest-report.sarif").strip(),
        "path": os.environ.get("INPUT_PATH", ".").strip(),
        "comment_summary": os.environ.get("INPUT_COMMENT_SUMMARY", "false").lower().strip(),
        "github_token": os.environ.get("INPUT_GITHUB_TOKEN", "").strip(),
    }


def resolve_pr_baseline(inputs: Dict[str, str], repo_root: Path) -> Optional[str]:
    """Determine the target baseline commit/ref from inputs or GitHub Actions environment."""
    if inputs["baseline"]:
        return inputs["baseline"]

    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if event_path and os.path.exists(event_path):
        try:
            with open(event_path, "r", encoding="utf-8") as f:
                event_data = json.load(f)
            base_sha = event_data.get("pull_request", {}).get("base", {}).get("sha")
            if base_sha:
                return str(base_sha)
        except Exception:
            pass

    base_ref = os.environ.get("GITHUB_BASE_REF")
    if base_ref:
        return f"origin/{base_ref}"

    return None


def ensure_git_baseline_available(baseline_ref: str, repo_root: Path) -> bool:
    """Verify that baseline ref is present locally in Git history, attempting fetch if needed."""
    clean_ref = baseline_ref.strip()
    if (
        not clean_ref
        or clean_ref.startswith("-")
        or any(c in clean_ref for c in ("\n", "\r", "\0"))
    ):
        return False

    resolved = resolve_git_ref(clean_ref, repo_root)
    if resolved:
        return True

    # Build safe fetch refspecs with --depth=50 placed before -- separator
    target_ref = clean_ref.removeprefix("origin/")
    fetch_specs: List[str] = []
    if clean_ref.startswith("origin/") and target_ref:
        fetch_specs.append(f"refs/heads/{target_ref}:refs/remotes/origin/{target_ref}")
    fetch_specs.extend([clean_ref, target_ref])

    base_branch = os.environ.get("GITHUB_BASE_REF", "").strip()
    if base_branch and not base_branch.startswith("-"):
        fetch_specs.append(f"refs/heads/{base_branch}:refs/remotes/origin/{base_branch}")

    for spec in dict.fromkeys(fetch_specs):
        if not spec or spec.startswith("-"):
            continue
        code, _, _ = run_git_command(["fetch", "--depth=50", "origin", "--", spec], cwd=repo_root)
        if code == 0 and resolve_git_ref(clean_ref, repo_root):
            return True

    # Try unshallow only if repository is currently shallow
    if is_git_shallow(repo_root):
        run_git_command(["fetch", "--unshallow"], cwd=repo_root)
        return resolve_git_ref(clean_ref, repo_root) is not None

    return False


def _sanitize_md_table_cell(text: str) -> str:
    """Sanitize text for safe insertion into Markdown table cells without layout breakage."""
    return text.replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'").strip()


def format_step_summary(
    session: SessionMetadata,
    review_status: str,
    fail_on: str,
    violating_count: int,
) -> str:
    """Format rich GitHub Step Summary in Markdown."""
    status_badge = "✅ Passed" if review_status == "passed" else "❌ Failed"
    crit_count = sum(1 for f in session.findings if f.severity == FindingSeverity.CRITICAL)
    high_count = sum(1 for f in session.findings if f.severity == FindingSeverity.HIGH)
    med_count = sum(1 for f in session.findings if f.severity == FindingSeverity.MEDIUM)
    low_count = sum(
        1 for f in session.findings if f.severity in {FindingSeverity.LOW, FindingSeverity.INFO}
    )

    clean_baseline = _sanitize_md_table_cell(session.baseline_ref or "HEAD")

    lines: List[str] = [
        "# 🦅 TraceNest AI Code Audit",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Status** | {status_badge} |",
        f"| **Session ID** | `{session.session_id}` |",
        f"| **Baseline Reference** | `{clean_baseline}` |",
        f"| **Files Changed** | {len(session.file_changes)} |",
        f"| **Total Findings** | {len(session.findings)} |",
        f"| **Critical** | {crit_count} |",
        f"| **High** | {high_count} |",
        f"| **Medium** | {med_count} |",
        f"| **Low / Info** | {low_count} |",
        "",
    ]

    if review_status == "failed":
        lines.extend(
            [
                "> [!CAUTION]",
                f"> **Audit Policy Failure**: {violating_count} finding(s) met or exceeded severity threshold `{fail_on}`.",
                "",
            ]
        )

    if session.file_changes:
        lines.extend(
            [
                "### 📁 Changed Files",
                "",
                "| Status | File Path | Additions | Deletions |",
                "| :--- | :--- | :---: | :---: |",
            ]
        )
        for c in session.file_changes[:30]:
            clean_path = _sanitize_md_table_cell(c.path)
            renamed_note = (
                f" *(from `{_sanitize_md_table_cell(c.old_path)}`)*" if c.old_path else ""
            )
            lines.append(
                f"| {c.change_type.value.upper()} | `{clean_path}`{renamed_note} | +{c.additions} | -{c.deletions} |"
            )
        if len(session.file_changes) > 30:
            lines.append(f"| ... | *and {len(session.file_changes) - 30} more files* | | |")
        lines.append("")

    if session.findings:
        lines.extend(
            [
                "### 🔍 Detected Security & Policy Findings",
                "",
                "| Severity | Rule ID | Title | Location |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for f in session.findings:
            loc = f"{f.file_path}:{f.line_number}" if f.line_number else f.file_path
            clean_loc = _sanitize_md_table_cell(loc)
            clean_rule = _sanitize_md_table_cell(f.rule_id)
            clean_title = _sanitize_md_table_cell(f.title)
            sev_icon = (
                "🔴" if f.severity in {FindingSeverity.CRITICAL, FindingSeverity.HIGH} else "🟡"
            )
            lines.append(
                f"| {sev_icon} **{f.severity.value}** | `{clean_rule}` | {clean_title} | `{clean_loc}` |"
            )
        lines.append("")

        lines.append("<details><summary><strong>Detailed Finding Explanations</strong></summary>\n")
        for f in session.findings:
            loc = f"{f.file_path}:{f.line_number}" if f.line_number else f.file_path
            safe_title = _sanitize_md_table_cell(f.title)
            safe_rule = _sanitize_md_table_cell(f.rule_id)
            safe_loc = _sanitize_md_table_cell(loc)
            lines.append(f"#### [{f.severity.value}] {safe_title} ({safe_rule})")
            lines.append(f"- **Location:** `{safe_loc}`")
            lines.append(f"- **Explanation:** {f.explanation}")
            if f.evidence:
                safe_evidence = f.evidence.replace("```", "'''")
                lines.append(f"- **Evidence (redacted):**\n```\n{safe_evidence}\n```")
            lines.append(f"- **Recommendation:** *{f.recommendation}*")
            lines.append("")
        lines.append("</details>\n")
    else:
        lines.extend(
            [
                "> [!NOTE]",
                "> No security vulnerabilities, secret leaks, or policy violations detected in audited changes.",
                "",
            ]
        )

    return "\n".join(lines)


def write_github_output(outputs: Dict[str, Any]) -> None:
    """Set step output parameters in GitHub Actions runner."""
    output_file = os.environ.get("GITHUB_OUTPUT")
    if not output_file:
        return
    try:
        with open(output_file, "a", encoding="utf-8") as f:
            for k, v in outputs.items():
                safe_val = str(v).replace("\r", " ").replace("\n", " ")
                f.write(f"{k}={safe_val}\n")
    except Exception as e:
        sys.stderr.write(f"Warning: Failed to write to GITHUB_OUTPUT: {e}\n")


def write_step_summary(summary_markdown: str) -> None:
    """Append summary Markdown to GITHUB_STEP_SUMMARY file."""
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_file:
        return
    try:
        with open(summary_file, "a", encoding="utf-8") as f:
            f.write(summary_markdown + "\n")
    except Exception as e:
        sys.stderr.write(f"Warning: Failed to write to GITHUB_STEP_SUMMARY: {e}\n")


def post_pr_comment_if_safe(
    inputs: Dict[str, str],
    summary_markdown: str,
) -> None:
    """Post PR summary comment if enabled, credentials exist, and not blocked by fork security boundaries."""
    if inputs["comment_summary"] != "true":
        return

    token = inputs["github_token"]
    if not token:
        sys.stderr.write(
            "::notice::Skipping PR comment: 'comment-summary' requested but no 'github-token' provided.\n"
        )
        return

    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if not event_path or not os.path.exists(event_path):
        return

    try:
        with open(event_path, "r", encoding="utf-8") as f:
            event_data = json.load(f)

        pr = event_data.get("pull_request")
        if not pr:
            return

        # Check fork PR security boundary (including deleted fork repos)
        head_repo = pr.get("head", {}).get("repo")
        base_repo = pr.get("base", {}).get("repo")
        head_name = head_repo.get("full_name") if isinstance(head_repo, dict) else None
        base_name = base_repo.get("full_name") if isinstance(base_repo, dict) else None

        if not head_name or head_name != base_name:
            sys.stderr.write(
                "::notice::Skipping PR comment: pull request is from a fork repository where "
                "GITHUB_TOKEN has read-only permissions. Summary is available in GitHub Step Summary.\n"
            )
            return

        comments_url = pr.get("comments_url", "")
        if not comments_url:
            return

        # SSRF validation on comments_url
        parsed = urlparse(comments_url)
        api_env = os.environ.get("GITHUB_API_URL", "https://api.github.com")
        parsed_api = urlparse(api_env)
        allowed_hosts = {"api.github.com", parsed_api.netloc}

        if (
            parsed.scheme != "https"
            or parsed.netloc not in allowed_hosts
            or not parsed.path.startswith("/repos/")
        ):
            sys.stderr.write(
                f"::error::Security violation: Untrusted PR comments URL: '{comments_url}'\n"
            )
            return

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "TraceNest-Action",
        }
        resp = httpx.post(
            comments_url,
            headers=headers,
            json={"body": summary_markdown},
            timeout=15.0,
        )
        if resp.status_code in {200, 201}:
            print("::notice::Successfully posted TraceNest audit summary comment to Pull Request.")
        else:
            sys.stderr.write(
                f"Warning: GitHub API returned {resp.status_code} while posting PR comment: {resp.text}\n"
            )
    except Exception as e:
        sys.stderr.write(f"Warning: Could not post PR comment: {e}\n")


def run_action() -> int:
    """Main execution flow for TraceNest GitHub Action."""
    inputs = get_action_inputs()
    repo_root = Path(inputs["path"]).resolve()

    print(f"🦅 TraceNest GitHub Action starting audit in: {repo_root}")

    baseline_ref = resolve_pr_baseline(inputs, repo_root)
    print(f"Target baseline: {baseline_ref or '(uncommitted working tree / HEAD)'}")

    if baseline_ref:
        clean_base = baseline_ref.strip()
        if clean_base.startswith("-") or any(c in clean_base for c in ("\n", "\r", "\0")):
            sys.stderr.write(
                "::error::Security violation: Invalid characters or leading dash in baseline reference.\n"
            )
            return 1
        if not ensure_git_baseline_available(clean_base, repo_root):
            err_msg = (
                f"::error::TraceNest could not resolve baseline reference '{baseline_ref}' in Git history.\n"
                "This usually indicates a shallow checkout without sufficient commit history.\n"
                "Fix: Configure 'actions/checkout' with 'fetch-depth: 0' in your workflow:\n"
                "  - uses: actions/checkout@v4\n"
                "    with:\n"
                "      fetch-depth: 0\n"
            )
            sys.stderr.write(err_msg)
            write_step_summary(
                f"# 🦅 TraceNest AI Code Audit\n\n"
                f"> [!CAUTION]\n"
                f"> **Audit Failed**: Baseline reference `{baseline_ref}` could not be resolved in Git history.\n\n"
                f"Please ensure full Git history is checked out by setting `fetch-depth: 0` on `actions/checkout`.\n"
            )
            return 1

    try:
        config = load_config(project_root=repo_root)
        storage_path = ensure_storage_dir(repo_root, config.storage.dir_name)
        db = Database(storage_path / "tracenest.db")
        session = create_review_session(
            repo_root=repo_root,
            config=config,
            db=db,
            baseline_ref=baseline_ref,
            labels=["github-actions", "pr-audit"],
        )
    except SnapshotNotFoundError as e:
        sys.stderr.write(f"::error::Baseline resolution failed: {e}\n")
        return 1
    except GitError as e:
        sys.stderr.write(f"::error::Git operation failed: {e}\n")
        return 1
    except Exception as e:
        sys.stderr.write(f"::error::Unexpected audit failure: {e}\n")
        return 1

    # Generate SARIF report
    sarif_rel_path = inputs["sarif_file"]
    if any(c in sarif_rel_path for c in ("\n", "\r", "\0")):
        sys.stderr.write("::error::Security violation: Invalid control characters in SARIF path.\n")
        return 1
    sarif_out_path = (repo_root / sarif_rel_path).resolve()
    if not is_path_safe(repo_root, sarif_out_path):
        sys.stderr.write(
            f"::error::Security violation: SARIF output path '{sarif_rel_path}' escapes repository root.\n"
        )
        return 1

    sarif_out_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_json = generate_sarif_report(session)
    sarif_out_path.write_text(sarif_json, encoding="utf-8")
    print(f"::notice::TraceNest SARIF 2.1.0 report written to: {sarif_out_path}")

    # Evaluate severity threshold
    fail_on = inputs["fail_on_severity"]
    target_rank = SEVERITY_RANKS.get(fail_on, 5)
    violating = [
        f for f in session.findings if SEVERITY_RANKS.get(f.severity.value, 0) >= target_rank
    ]

    review_status = "failed" if (violating and fail_on != "NONE") else "passed"

    crit_count = sum(1 for f in session.findings if f.severity == FindingSeverity.CRITICAL)
    high_count = sum(1 for f in session.findings if f.severity == FindingSeverity.HIGH)

    # Set GitHub Action outputs
    write_github_output(
        {
            "findings-count": len(session.findings),
            "critical-count": crit_count,
            "high-count": high_count,
            "sarif-file": sarif_rel_path,
            "review-status": review_status,
            "session-id": session.session_id,
        }
    )

    # Render and post summary
    summary_markdown = format_step_summary(
        session=session,
        review_status=review_status,
        fail_on=fail_on,
        violating_count=len(violating),
    )
    write_step_summary(summary_markdown)
    post_pr_comment_if_safe(inputs, summary_markdown)

    if review_status == "failed":
        sys.stderr.write(
            f"::error::TraceNest audit failed: {len(violating)} finding(s) met or exceeded severity threshold '{fail_on}'.\n"
        )
        return 1

    print("::notice::TraceNest audit completed successfully with no threshold violations.")
    return 0


if __name__ == "__main__":
    sys.exit(run_action())
