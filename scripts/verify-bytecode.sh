#!/usr/bin/env bash
# Independently verify that the live XHumanAgentBinder v1.1 matches this repo (read-only).
# Needs: foundry (forge, cast), python3. Compiles with foundry.toml settings (solc 0.8.26, cancun, optimizer 200).
#   git checkout 213695c && git submodule update --init --recursive && ./scripts/verify-bytecode.sh
set -euo pipefail
RPC=${BSC_RPC_URL:-https://bsc-rpc.publicnode.com}
BINDER=0x041EE45770F954419cd1040598ebb64A0a777fb0
TX=0xeb11df8af876b0100e0c62cd4a45a208ccb9ac6f2ad944ba57d0b0ad210707ea
ARGS=00000000000000000000000060b9262456de011f7d15a54cdd8c48baaa8b022f000000000000000000000000e3ec133e29addfbba26a412c38ed5de37195156f000000000000000000000000e1580b21b5094a79be07abf7d959c7db8c679e0a00000000000000000000000081714a558a9a53643e9d30154f0b54c61cb50123
forge build >/dev/null
INPUT=$(cast tx "$TX" input --rpc-url "$RPC") CODE=$(cast code "$BINDER" --rpc-url "$RPC") ARGS=$ARGS python3 - <<'PY'
import json, os
art = json.load(open('out/XHumanAgentBinder.sol/XHumanAgentBinder.json'))
strip = lambda s: s.lower().replace('0x', '')
creation = strip(art['bytecode']['object']) + os.environ['ARGS']
ok1 = creation == strip(os.environ['INPUT'])
print('creation bytecode + constructor args == deploy tx input:', ok1)
code, rt = list(strip(os.environ['CODE'])), list(strip(art['deployedBytecode']['object']))
for refs in art['deployedBytecode']['immutableReferences'].values():
    for r in refs:
        s, n = r['start'] * 2, r['length'] * 2
        code[s:s+n] = rt[s:s+n] = ['0'] * n
ok2 = code == rt
print('runtime bytecode == on-chain code (immutable slots masked):', ok2)
raise SystemExit(0 if ok1 and ok2 else 1)
PY
