#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
mkdir -p vendor

while read -r name url revision; do
  target="vendor/$name"
  if [[ -d "$target/.git" ]]; then
    actual=$(git -C "$target" rev-parse HEAD)
    if [[ "$actual" != "$revision" ]] || [[ -n $(git -C "$target" status --porcelain --untracked-files=no) ]]; then
      printf 'Unexpected revision or modified tracked files in %s\n' "$target" >&2
      exit 1
    fi
    continue
  fi
  temporary=$(mktemp -d "vendor/.${name}.XXXXXX")
  trap 'rm -rf -- "$temporary"' EXIT
  git -C "$temporary" init --quiet
  git -C "$temporary" fetch --quiet --depth=1 "$url" "$revision"
  git -C "$temporary" checkout --quiet --detach FETCH_HEAD
  [[ $(git -C "$temporary" rev-parse HEAD) == "$revision" ]]
  mv -T -- "$temporary" "$target"
  trap - EXIT
done < dependencies.lock
