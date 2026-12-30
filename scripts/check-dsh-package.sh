#!/usr/bin/env bash
# 从本地压缩包安装，在空白配置下核对真实宿主、工具注册和打包的 Python 子集。
set -euo pipefail
cd "$(dirname "$0")/.."
python="${SIP_PYTHON:-$PWD/.venv/bin/python}"
"$python" -I -B -c 'import importlib.util; assert importlib.util.find_spec("sip_protocol") is None, "use uv sync --frozen --no-dev --no-install-project"'

node --test tests/dsh-package-audit.mjs
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
src="$PWD"
npm pack --offline --ignore-scripts --loglevel=error --pack-destination "$work"
for version in 0.4.0-alpha.3 0.4.0-rc.1; do
  (
    run="$work/$version"
    mkdir -p "$run/host" "$run/home" "$run/profile"
    cp "$src/tests/dsh-packed.mjs" "$run/host/"
    cd "$run/host"
    echo '{"private":true,"name":"sip-check","dsh":{"profile":{"bundles":["@deepseek-ai/dsh-base","dsh-sip-protocol"]}}}' > package.json
    npm install --ignore-scripts --no-audit --no-fund --no-save --no-package-lock \
      "@deepseek-ai/dsh@$version" "@deepseek-ai/dsh-tools@$version" "$work"/dsh-sip-protocol-*.tgz

    # 仅给独立宿主提供测试所需的变量，防止继承账号配置。
    isolated=(env -i "PATH=$PATH" "HOME=$run/home" "TMPDIR=$run" "DSH_HOME=$run/profile"
      DSH_TELEMETRY_DISABLED=1 "SIP_PYTHON=$python")
    "${isolated[@]}" node dsh-packed.mjs
    cd node_modules/dsh-sip-protocol
    mkdir tests
    cp "$src"/tests/dsh*.test.mjs tests/
    "${isolated[@]}" node --test tests/dsh*.test.mjs
  )
done
