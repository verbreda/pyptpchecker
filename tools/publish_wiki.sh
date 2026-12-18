#!/usr/bin/env bash
# Publish the Markdown files in wiki/ to the repository's GitHub wiki.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
origin=$(git -C "$repo_root" remote get-url origin)
slug=$(printf '%s' "$origin" |
    sed -E 's#(git@|https://)github\.com[:/]##; s#\.git$##')
wiki_url="https://github.com/${slug}.wiki.git"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if ! git clone --quiet "$wiki_url" "$tmp/wiki" 2>/dev/null; then
    cat >&2 <<EOF
error: wiki repository not found: $wiki_url

GitHub only creates the wiki git repository after the first page exists.
Open https://github.com/${slug}/wiki, create a placeholder page once,
then rerun this script. No content will be lost: the sources are in wiki/.
EOF
    exit 1
fi

cp "$repo_root"/wiki/*.md "$tmp/wiki/"
cd "$tmp/wiki"
git add .
if git diff --cached --quiet; then
    echo "wiki already up to date"
    exit 0
fi

git commit -m "Update wiki from ${slug} $(git -C "$repo_root" rev-parse --short HEAD)"
git push --quiet
echo "published wiki: https://github.com/${slug}/wiki"
