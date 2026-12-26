#!/usr/bin/env bash
# Refuse to publish unless the `release` environment requires a manual approval. GitHub creates an
# unprotected environment on first use, so the rule has to be checked, not assumed.
set -euo pipefail
: "${GH_TOKEN:?}" "${REPO:?}"
rules=$(gh api "repos/$REPO/environments/release" --jq '[.protection_rules[]?.type] | join(",")') \
    || { echo "::error::cannot read environment 'release' (missing, or the token lacks actions: read)"; exit 1; }
case ",$rules," in
    *,required_reviewers,*) echo "environment release: $rules" ;;
    *) echo "::error::environment 'release' has no required reviewer (rules: ${rules:-none}); see CONTRIBUTING 'Releasing'"; exit 1 ;;
esac
