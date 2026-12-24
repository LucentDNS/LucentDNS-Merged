#!/usr/bin/env bash
# 把 filter.txt 发布到独立分支 dist，分支内永远只有一个提交（整体覆盖）
# 好处：订阅链接稳定，仓库体积恒定（约 1.6 MB），main 历史不被大文件污染
set -euo pipefail

FILE="filter.txt"
BRANCH="dist"

[ -s "$FILE" ] || { echo "filter.txt 不存在或为空，中止"; exit 1; }

REMOTE="${PUBLISH_REMOTE:-https://x-access-token:${GH_TOKEN:?缺少 GH_TOKEN}@github.com/${GITHUB_REPOSITORY:?缺少 GITHUB_REPOSITORY}.git}"

# 与远端已有版本比对规则行（忽略 ! 头部，头部含每次构建的时间戳）
if git fetch --depth=1 --quiet "$REMOTE" "$BRANCH" 2>/dev/null; then
  if diff -q <(git show "FETCH_HEAD:${FILE}" | grep -v '^!') <(grep -v '^!' "$FILE") >/dev/null; then
    echo "规则与 ${BRANCH} 分支现有版本一致，跳过"
    exit 0
  fi
fi

VERSION="$(grep -m1 '^! Version:' "$FILE" | sed 's/^! Version: *//')"
ENTRIES="$(grep -c '^||' "$FILE")"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cp "$FILE" "$TMP/$FILE"
cd "$TMP"
git init -q
git config core.autocrlf false
printf 'filter.txt -text\n' > .gitattributes
git checkout -q -b "$BRANCH"
git config user.name  "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git add "$FILE"
git commit -q -m "filter: ${VERSION} (${ENTRIES} entries)"
git push --quiet --force "$REMOTE" "HEAD:${BRANCH}"

echo "已发布 https://github.com/${GITHUB_REPOSITORY:-LucentDNS/LucentDNS-Merged}/blob/${BRANCH}/${FILE}"
