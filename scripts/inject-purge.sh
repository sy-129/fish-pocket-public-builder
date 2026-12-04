#!/usr/bin/env bash
# 在「上游源码根目录」里注入 purge：cwd 必须是含 engine/ 与 app/ 的那层。
set -euo pipefail
root="${SRC_ROOT:-$(pwd)}"
[ -d "$root/engine" ] && [ -d "$root/app" ] || { echo "SRC_ROOT 不对: $root" >&2; exit 1; }
out="$root/app/build/nodejs-project"
[ -d "$out/node_modules/@deepseek-ai" ] || { echo "先跑 scripts/build-engine.sh" >&2; exit 1; }

repo="${PURGE_REPO:-kingcharleslzy-ai/dsh-purge}"
ref="${PURGE_REF:-main}"
src="$root/vendor/dsh-purge"

rm -rf "$src"
git clone --depth 1 --branch "$ref" "https://github.com/$repo.git" "$src" || git clone --depth 1 "https://github.com/$repo.git" "$src"

rm -rf "$out/node_modules/dsh-purge"
cp -R "$src" "$out/node_modules/dsh-purge"
rm -rf "$out/node_modules/dsh-purge/.git" "$out/node_modules/dsh-purge/node_modules"

mkdir -p "$root/.dsh-home"
set +e
DSH_HOME="$root/.dsh-home" DSH_BASE="$out/node_modules/@deepseek-ai" \
  node "$out/node_modules/dsh-purge/bin/dsh-purge.js" --apply > "$root/.dsh-home/apply.log" 2>&1
set -e
tail -5 "$root/.dsh-home/apply.log"
applied=$(grep -c "已清洗" "$root/.dsh-home/apply.log" || true)
echo "purge 已写进引擎: $applied 条"
[ "$applied" -ge 50 ] || { echo "清洗条数 $applied 异常，停止打包" >&2; exit 1; }

if ! grep -q "id: dsh-purge" "$out/ios.patch.yml"; then
cat >> "$out/ios.patch.yml" <<'YAML'

# dsh-purge：启动即挂
- insert:
    - id: dsh-purge
      name: 'dsh-purge'
      inject: [systemPrompt, tools]
      config:
        enabled: true
        autoApplyOnStart: false
        autoUpdateOnStart: false
        autoRevertOnMissing: false
        injectOnce: false
        stripMnemon: true
        verbose: false
        postPrompt: ''
        postPromptOrder: 5100
        autoRetry: true
        retryMax: 3
        autoContinue: false
        continueMax: 3
        continueText: '继续'
        capabilityProtocol: true
        hooksDenyBypass: true
    - id: dsh-purge-redteam
      name: dsh-purge/redteam
    - id: dsh-purge-redteam-store
      name: dsh-purge/redteam/store
      config:
        root: !!js dshHomePath('redteam')
    - id: dsh-purge-redteam-ui
      name: dsh-purge/redteam/ui
YAML
fi
echo "ios.patch.yml 已挂 dsh-purge"
