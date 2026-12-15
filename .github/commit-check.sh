#!/usr/bin/env bash
# commit-check.sh <tip> [<exclude>…]   checks the commits of <tip> that no <exclude> has
# commit-check.sh --github             the same for the push or pull request that started the workflow
set -euo pipefail

OWNER="108084312+Mopsyyk@users.noreply.github.com"
BOT="49699333+dependabot[bot]@users.noreply.github.com"
GITHUB_WEB="noreply@github.com"

if [ "${1:-}" = --github ]; then
    if [ "$GITHUB_EVENT_NAME" = pull_request ]; then
        set -- "$(jq -r .pull_request.head.sha "$GITHUB_EVENT_PATH")" "$(jq -r .pull_request.base.sha "$GITHUB_EVENT_PATH")"
    else
        before=$(jq -r '.before // ""' "$GITHUB_EVENT_PATH")
        set -- "$GITHUB_SHA"
        [[ $before =~ ^0*$ ]] || set -- "$@" "$before"
        [ "$GITHUB_REF_NAME" = main ] || set -- "$@" origin/main
    fi
fi
[ $# -ge 1 ] || { sed -n '2,3p' "${BASH_SOURCE[0]}" | sed 's/^# *//'; exit 2; }

tip=$1
shift
excludes=("${@/#/^}")
mapfile -t commits < <(git rev-list "$tip" "${excludes[@]}")
[ ${#commits[@]} -gt 0 ] || exit 0

problems=0
fail() { printf '%s %s\n   %s\n' "${1:0:7}" "$(git log -1 --format=%s "$1")" "$2"; problems=$((problems + 1)); }
signs() { git log --no-walk=unsorted --no-merges -p --format='commit %H' --stdin | git patch-id --stable; }

for commit in "${commits[@]}"; do
    IFS=$'\t' read -r author committer parents subject < <(git log -1 --format=$'%ae\t%ce\t%p\t%s' "$commit")
    case $author in
        "$OWNER") ;;
        "$BOT") continue ;;
        *) fail "$commit" "authored by $author. Commit as $OWNER: set user.email, or GIT_AUTHOR_EMAIL and GIT_COMMITTER_EMAIL where the agent runs." ;;
    esac
    case $committer in
        "$OWNER" | "$BOT" | "$GITHUB_WEB") ;;
        *) fail "$commit" "committed by $committer, not $OWNER." ;;
    esac
    if git log -1 --format=%b "$commit" | grep -i '^co-authored-by:' | grep -viqF -e "$OWNER" -e "$BOT"; then
        fail "$commit" "has a co-author. The owner is the only author: drop the trailer."
    fi
    if git log -1 --format=%b "$commit" | grep -Eiq '^\W*generated (with|by) '; then
        fail "$commit" "says what generated it. Drop that line."
    fi
    read -ra parent <<<"$parents"
    if [ ${#parent[@]} -gt 1 ]; then
        [[ $subject != *"into HEAD"* ]] || fail "$commit" "was merged in a checkout on no branch. Squash the branch into main instead."
        if git merge-base --is-ancestor "${parent[1]}" origin/main && ! git merge-base --is-ancestor "${parent[0]}" origin/main; then
            fail "$commit" "merges main into a branch. Rebase the branch on main instead."
        fi
        continue
    fi
    [ ${#subject} -le 72 ] || fail "$commit" "the subject has ${#subject} characters. Keep it under 73 and put the reason in the body."
    if [[ $subject =~ ^[a-z]+(\(.*\))?!?: ]]; then
        fail "$commit" "starts with a type prefix. Write the subject as a plain imperative sentence."
    fi
    if [[ $subject =~ ^Update\ [^\ ]+$ ]]; then
        fail "$commit" "has GitHub's default subject. Say what changed."
    fi
    if grep -q '[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]' <<<"$subject"; then
        fail "$commit" "is not in English."
    fi
done

declare -A known
while read -r sign commit; do known[$sign]=$commit; done < <(
    git rev-list --no-merges --max-count=600 "$tip" | grep -vxFf <(printf '%s\n' "${commits[@]}") | signs)
while read -r sign commit; do
    if [ -n "${known[$sign]:-}" ]; then
        fail "$commit" "repeats ${known[$sign]:0:7}, which has the same change. Drop one of them."
    fi
    known[$sign]=$commit
done < <(printf '%s\n' "${commits[@]}" | signs)

[ "$problems" = 0 ] || { echo "$problems commit problem(s)"; exit 1; }
echo "commits: ${#commits[@]} checked, clean"
