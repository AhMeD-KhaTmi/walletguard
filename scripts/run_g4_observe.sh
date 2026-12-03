#!/usr/bin/env bash
set -euo pipefail

manifest=$(realpath -e "${1:?usage: bash scripts/run_g4_observe.sh /path/to/frozen/model.json}")
work=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$work"
printf 'Observe revision %s\n' "$(git rev-parse HEAD)"

python="$work/.venv/bin/python"
test -x "$python"
c3="$work/ml/artifacts/model_base_volume_v1.joblib"
redis_port=16386
api_port=18080
mock_port=18081
redis_url="redis://127.0.0.1:$redis_port/0"
mkdir -p "$work/eval/runs"
run_root=$(mktemp -d "$work/eval/runs/g4-observe.XXXXXXXX")
run_id="g4-observe-${run_root##*.}"
printf 'Evidence directory %s/%s\n' "$run_root" "$run_id"

"$python" -c 'import sys; from waf.config import Config; from waf.shadow_detector import ShadowDetector; ShadowDetector.load(sys.argv[1], Config(model_path=sys.argv[2]))' \
    "$manifest" "$c3"
printf 'Exact frozen candidate and C3 loaded\n'
sudo -v

redis-server --bind 127.0.0.1 --port "$redis_port" --save '' --appendonly no \
    --dir "$run_root" >"$run_root/redis.log" 2>&1 &
redis_pid=$!
cleanup() {
    if kill -0 "$redis_pid" 2>/dev/null; then
        kill "$redis_pid" 2>/dev/null || true
        wait "$redis_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT

for attempt in {1..20}; do
    if ! kill -0 "$redis_pid" 2>/dev/null; then
        printf 'Dedicated Redis exited. See %s/redis.log\n' "$run_root" >&2
        exit 1
    fi
    server_pid=$(redis-cli --raw -p "$redis_port" INFO server 2>/dev/null |
        tr -d '\r' | awk -F: '$1 == "process_id" {print $2}') || true
    if [[ "$server_pid" == "$redis_pid" ]]; then
        break
    fi
    sleep .25
done
if [[ "$server_pid" != "$redis_pid" ]]; then
    printf 'Dedicated Redis identity was not verified. See %s/redis.log\n' "$run_root" >&2
    exit 1
fi

sudo env GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory "GIT_CONFIG_VALUE_0=$work" \
    LLM_BACKEND=mock WAF_C4_QUALIFY=0 WAF_OBSERVE_RESERVATION_HISTORY=1 \
    "WAF_SHADOW_MODEL_MANIFEST=$manifest" \
    "$python" scripts/supervised_harness.py --runs "$run_root" --redis-url "$redis_url" \
    --python "$python" run --config C1 --workload benign --journey fixed-v1 \
    --sensor --sensor-warmup 75 --users 5 --timeout 25 --duration 75s --seed 9551 \
    --model "$c3" --api-port "$api_port" --mock-port "$mock_port" \
    --target "http://10.20.0.1:$api_port" --run-id "$run_id"
"$python" -m scripts.check_shadow_smoke "$run_root/$run_id" "$manifest"
