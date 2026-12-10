# TraceNest GitHub Action Integration Guide

The official **TraceNest GitHub Action** audits code changes made by AI coding agents directly within your GitHub Pull Request workflow. It detects hardcoded secrets, scope boundary violations, unauthorized dependency modifications, destructive shell commands, and path traversals before AI-authored code is merged.

---

## Quickstart

Add `.github/workflows/tracenest-audit.yml` to your repository:

```yaml
name: "TraceNest PR Audit"

on:
  pull_request:
    branches: [main, master]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  audit:
    name: "Audit AI Changes"
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v4
        with:
          # Required: ensures base commit history is available for comparison
          fetch-depth: 0

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Run TraceNest Audit
        id: tracenest
        uses: SultanGun/TraceNest@v0.1.0
        with:
          fail-on-severity: "CRITICAL"
          sarif-file: "tracenest-report.sarif"
          comment-summary: "true"
          github-token: ${{ secrets.GITHUB_TOKEN }}

      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always() && steps.tracenest.outputs.sarif-file != '' && (github.event.pull_request.head.repo.full_name == github.repository || github.event_name != 'pull_request')
        with:
          sarif_file: ${{ steps.tracenest.outputs.sarif-file }}
          category: tracenest
```

---

## Action Specification

### Inputs

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `baseline` | No | `""` | Baseline Git commit, branch, or ref to compare against. Defaults to the PR base SHA or `origin/${{ github.base_ref }}`. |
| `fail-on-severity` | No | `"CRITICAL"` | Severity threshold triggering workflow failure. Allowed values: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, `NONE`. |
| `sarif-file` | No | `"tracenest-report.sarif"` | Destination file path for standard SARIF 2.1.0 report output. |
| `path` | No | `"."` | Path to the repository root directory. |
| `comment-summary` | No | `"false"` | Post a summary comment on the Pull Request. Requires `pull-requests: write`. Automatically disabled on fork PRs for security. |
| `github-token` | No | `""` | GitHub token for posting PR comments. Required only when `comment-summary` is `"true"`. |
| `install-tracenest` | No | `"true"` | Automatically install TraceNest if not already present in the runner environment. |

### Outputs

| Output | Description | Example |
| :--- | :--- | :--- |
| `findings-count` | Total count of security and policy findings detected. | `2` |
| `critical-count` | Count of CRITICAL severity findings. | `0` |
| `high-count` | Count of HIGH severity findings. | `1` |
| `sarif-file` | Path to the generated SARIF 2.1.0 report file. | `tracenest-report.sarif` |
| `review-status` | Outcome of the audit: `passed` or `failed`. | `passed` |
| `session-id` | Unique TraceNest review session identifier. | `sess_20261122_123456_a1b2c3` |

---

## Git History & Shallow Checkout Handling

### Why `fetch-depth: 0` is Recommended
TraceNest deterministically diffs all committed changes in the Pull Request against the target base branch (e.g. `origin/main`). By default, `actions/checkout` performs a shallow checkout with `fetch-depth: 1`, fetching only the single head commit. 

If the base commit is missing from local history, TraceNest will:
1. Attempt an on-demand targeted fetch of the base reference (`git fetch origin <ref> --depth=50`).
2. If the reference remains unresolved, fail with an explicit, non-silent error message instructing developers to configure `fetch-depth: 0`.

> [!IMPORTANT]
> TraceNest **never silently falls back** to auditing the entire repository or checking only uncommitted files when baseline resolution fails. Non-zero exit ensures CI pipelines cannot pass due to hidden checkout limitations.

---

## GitHub Code Scanning & SARIF 2.1.0

TraceNest generates standards-compliant **SARIF 2.1.0** reports. Integrating with GitHub Code Scanning surfaces findings directly in the GitHub **Security** tab and inline on Pull Request diff lines:

```yaml
- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  if: always() && steps.tracenest.outputs.sarif-file != '' && (github.event.pull_request.head.repo.full_name == github.repository || github.event_name != 'pull_request')
  with:
    sarif_file: ${{ steps.tracenest.outputs.sarif-file }}
    category: tracenest
```

### Permissions Matrix

| Feature | Required Permission | Notes |
| :--- | :--- | :--- |
| **Basic Audit & Step Summary** | `contents: read` | Standard read-only access. Works on **all** PRs including forks with zero elevated privileges. |
| **SARIF Upload (`upload-sarif@v3`)** | `security-events: write` | In public repositories, fork PRs receive read-only tokens; use conditional check to skip gracefully. |
| **PR Comments (`comment-summary: "true"`)** | `pull-requests: write` | Auto-suppressed on fork PRs to preserve GitHub fork isolation boundaries. |

---

## Pull Request Summaries & Fork PR Security

### GitHub Step Summary (All PRs)
TraceNest always publishes a detailed, structured Markdown summary to `$GITHUB_STEP_SUMMARY`.
- Works on **every Pull Request**, including public forks.
- Requires **zero extra permissions** (`contents: read` is sufficient).
- Redacts all secrets and credentials before display.

### PR Comments & Fork Security Boundaries
When `comment-summary: "true"` is configured:
- On **internal branches / same-repository PRs**: Posts a comment directly to the PR conversation.
- On **fork Pull Requests**: GitHub enforces a strict security boundary—`GITHUB_TOKEN` is granted read-only access to prevent untrusted code from modifying repository state. TraceNest detects fork executions (`head.repo != base.repo`) and automatically suppresses comment creation without failing the job, pointing reviewers to the Step Summary instead.

---

## Using TraceNest CLI Directly in CI

If you prefer not to use composite actions, you can run the TraceNest CLI directly:

```yaml
steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0

  - uses: actions/setup-python@v5
    with:
      python-version: "3.12"

  - run: pip install tracenest

  # Audit against PR base commit and fail on HIGH or CRITICAL findings
  - run: |
      tracenest review --baseline ${{ github.event.pull_request.base.sha }} --fail-on HIGH
      tracenest report --format sarif --output tracenest-report.sarif
```
