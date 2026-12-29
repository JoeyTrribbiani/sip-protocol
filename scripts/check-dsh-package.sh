#!/usr/bin/env bash
# 从本地压缩包安装，在空白配置下核对真实宿主、工具注册和打包的 Python 子集。
set -euo pipefail
cd "$(dirname "$0")/.."
python="${SIP_PYTHON:-$PWD/.venv/bin/python}"
"$python" -I -B -c 'import importlib.util; assert importlib.util.find_spec("sip_protocol") is None, "use uv sync --frozen --no-dev --no-install-project"'

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/host" "$work/home" "$work/profile"
npm pack --offline --ignore-scripts --loglevel=error --pack-destination "$work"
cp tests/dsh-packed.mjs "$work/host/"
src="$PWD"
cd "$work/host"
echo '{"private":true,"name":"sip-check","dsh":{"profile":{"bundles":["@deepseek-ai/dsh-base","dsh-sip-protocol"]}}}' > package.json
npm install --ignore-scripts --no-audit --no-fund --no-save --no-package-lock \
  @deepseek-ai/dsh@0.4.0-rc.1 @deepseek-ai/dsh-tools@0.4.0-rc.1 "$work"/dsh-sip-protocol-*.tgz

# 仅给独立宿主提供测试所需的变量，防止继承账号配置。
isolated=(env -i "PATH=$PATH" "HOME=$work/home" "TMPDIR=$work" "DSH_HOME=$work/profile"
  DSH_TELEMETRY_DISABLED=1 "SIP_PYTHON=$python")
"${isolated[@]}" node dsh-packed.mjs
cd node_modules/dsh-sip-protocol
mkdir tests
cp "$src"/tests/dsh*.test.mjs tests/
"${isolated[@]}" node --test tests/dsh*.test.mjs
