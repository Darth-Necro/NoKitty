#!/usr/bin/env bash
# Verifies that required foundation documents exist and that relative Markdown links
# in repository documentation resolve to files in the repository.
#
# Scope: relative links only. External URLs are not fetched (no network dependence).
# Exit status: 0 on success, 1 on any missing file or broken relative link.
set -euo pipefail

cd "$(dirname "$0")/.."

required=(
  LICENSE NOTICE THIRD_PARTY_LICENSES.md README.md CHANGELOG.md CODE_OF_CONDUCT.md
  CONTRIBUTING.md GOVERNANCE.md SECURITY.md REQUIREMENTS.md ACCEPTANCE.md
  PROJECT_STATUS.md ROADMAP.md AGENTS.md CLAUDE.md
  docs/architecture/SUBSYSTEMS.md
  docs/development/GETTING_STARTED.md docs/development/TESTING.md
  docs/development/PROVIDER_READINESS.md
  docs/decisions/README.md docs/decisions/ADR-0000-template.md
  docs/decisions/ADR-0001-workspace-organization.md
  docs/decisions/ADR-0002-toolchain.md
  docs/decisions/ADR-0003-github-actions-baseline.md
  docs/decisions/ADR-0004-dependency-security-tooling.md
  docs/decisions/ADR-0005-proposed-licensing.md
  docs/decisions/ADR-0006-experimental-classification.md
  docs/process/AGENT_COORDINATION.md docs/process/README.md
  docs/security/SECURITY_CLAIMS.md docs/security/UNSAFE_INVENTORY.md docs/security/FFI_REVIEW.md
  THREAT_MODEL.md specifications/RELEASE_V0_1.md
  scripts/check-vector-provenance.sh
  docs/development/ASSESSMENT.md docs/development/DEFENSIVE_PLAN.md
  docs/security/ASSESSMENT_PRIVACY.md docs/decisions/ADR-0201-assessment-crate.md
  docs/legal/LICENSING.md
  docs/security/SECURITY_LIMITATIONS.md
  branding/BRAND_GUIDELINES.md
  .github/pull_request_template.md .github/dependabot.yml
  .github/ISSUE_TEMPLATE/bug_report.md .github/ISSUE_TEMPLATE/feature_proposal.md
  .github/workflows/ci.yml .github/workflows/supply-chain.yml
  deny.toml rust-toolchain.toml rustfmt.toml Cargo.toml Cargo.lock
)

failures=0

for path in "${required[@]}"; do
  if [[ ! -f "$path" ]]; then
    echo "missing required file: $path" >&2
    failures=$((failures + 1))
  fi
done

# Check relative link targets in every Markdown file outside build output and .git.
while IFS= read -r doc; do
  dir="$(dirname "$doc")"
  # Extract inline link targets: the text between "](" and ")".
  while IFS= read -r target; do
    case "$target" in
      http://*|https://*|mailto:*|\#*|"") continue ;;
    esac
    file_part="${target%%#*}"
    [[ -z "$file_part" ]] && continue
    if [[ ! -e "$dir/$file_part" ]]; then
      echo "broken relative link in $doc: $target" >&2
      failures=$((failures + 1))
    fi
  done < <(grep -oE '\]\([^)[:space:]]+\)' "$doc" | sed -E 's/^\]\((.*)\)$/\1/' || true)
done < <(find . -name '*.md' -not -path './target/*' -not -path './.git/*' | sort)

if (( failures > 0 )); then
  echo "check-docs: $failures problem(s) found" >&2
  exit 1
fi
echo "check-docs: all required files present; no broken relative links"
