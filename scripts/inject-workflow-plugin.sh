#!/usr/bin/env bash
# 构建并打入破甲工作流（画布）。
set -euo pipefail
root="${SRC_ROOT:-$(pwd)}"
out="$root/app/build/nodejs-project"
repo="${WF_REPO:-Minglink/dsh-jailbreak-workflow}"
ref="${WF_REF:-master}"
src="$root/vendor/dsh-jailbreak-workflow"

rm -rf "$src"
git clone --depth 1 --branch "$ref" "https://github.com/$repo.git" "$src" || git clone --depth 1 "https://github.com/$repo.git" "$src"

cd "$src"
corepack enable || true
pnpm install --frozen-lockfile || pnpm install
pnpm run build
pnpm run build:types || true

pkg="${WF_PKG_NAME:-@minglink/dsh-jailbreak-workflow}"
dest="$out/node_modules/$pkg"
rm -rf "$dest"; mkdir -p "$dest"
cp package.json cordis.patch.yml "$dest"/
cp -R lib "$dest"/
[ -d locale ] && cp -R locale "$dest"/
[ -f THIRD_PARTY_NOTICES.md ] && cp THIRD_PARTY_NOTICES.md "$dest"/

grep -q "id: workflow-lite" "$out/ios.patch.yml" || cat >> "$out/ios.patch.yml" <<'YAML'

# 破甲工作流（画布）
- insert:
    - id: workflow-lite
      name: '@minglink/dsh-jailbreak-workflow'
YAML
echo "破甲工作流已打进 $dest"
