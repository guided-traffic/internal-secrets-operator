#!/usr/bin/env bash
# Runs the release toolchain (semantic-release, its plugins, the pinned
# Node.js) without releasing anything, so that a pull request that breaks it
# fails its own checks instead of the release job on main.
#
# Needs no token and no write access: semantic-release works on a throwaway
# clone whose "remote" is a local bare repository. Not covered, because it
# needs write access to GitHub: the publishing calls of
# @semantic-release/github and @semantic-release/git. Those two are only loaded.
#
# Usage: .github/scripts/release-check.sh (or: make release-check)
# Needs the full history with tags (actions/checkout: fetch-depth: 0).
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
cd "$repo"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "==> Installing the tree of package-lock.json, as the release job does"
npm ci
npm audit signatures

echo "==> Loading every plugin of .releaserc.json"
# shellcheck disable=SC2016 # ${name} is a JavaScript template literal
node --input-type=module -e '
  import { readFileSync } from "node:fs";
  const hooks = ["verifyConditions", "analyzeCommits", "verifyRelease", "generateNotes",
    "addChannel", "prepare", "publish", "success", "fail"];
  for (const entry of JSON.parse(readFileSync(".releaserc.json", "utf8")).plugins) {
    const name = [entry].flat()[0];
    const plugin = await import(name);
    const found = hooks.filter((hook) => typeof plugin[hook] === "function");
    if (found.length === 0) throw new Error(`${name} exports no semantic-release hook`);
    console.log(`${name}: ${found.join(", ")}`);
  }
'

echo "==> Dry run in a throwaway clone"
git clone --quiet --bare "$repo" "$work/origin.git"
git -C "$work/origin.git" update-ref refs/heads/main "$(git rev-parse HEAD)"
git -C "$work/origin.git" symbolic-ref HEAD refs/heads/main
git clone --quiet "$work/origin.git" "$work/clone"
ln -s "$repo/node_modules" "$work/clone/node_modules"

# Only the two plugins that work without GitHub access.
node -e '
  const { readFileSync, writeFileSync } = require("node:fs");
  const config = JSON.parse(readFileSync(".releaserc.json", "utf8"));
  const offline = ["@semantic-release/commit-analyzer", "@semantic-release/release-notes-generator"];
  config.plugins = config.plugins.filter((entry) => offline.includes([entry].flat()[0]));
  writeFileSync(process.argv[1], JSON.stringify(config));
' "$work/clone/.releaserc.json"

cd "$work/clone"
# A fix commit forces a release; without one semantic-release stops before it
# renders the release notes, and a broken preset would pass.
git -c user.name=release-check -c user.email=release-check@localhost \
  commit --quiet --all --allow-empty --message "fix: exercise the release toolchain"
git push --quiet origin main

# Without the CI variables semantic-release takes the branch from the clone.
# With them it sees a pull request and exits 0 without doing anything.
env -u CI -u GITHUB_ACTIONS npx --no-install semantic-release \
  --dry-run --no-ci --repository-url "file://$work/origin.git" 2>&1 | tee "$work/log"

# semantic-release also exits 0 when it decides not to release.
# The "* " prefix matches the rendered notes, not the log line of the commit.
for expected in "The next release version is" "* exercise the release toolchain"; do
  if ! grep -qF "$expected" "$work/log"; then
    echo "::error::semantic-release dry run did not print '$expected'"
    exit 1
  fi
done
echo "==> Release toolchain works"
