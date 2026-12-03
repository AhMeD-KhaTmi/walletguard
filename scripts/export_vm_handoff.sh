#!/usr/bin/env bash
# Run as the VM owner. Export the project handoff without starting services.
set -euo pipefail
umask 077

joint="$HOME/walletguard-joint-v1-preflight.shq2MpKI"
step="$HOME/walletguard-joint-step-v1-run"
observe="$HOME/walletguard-g4-observe.ZwDsPvHR"
checkpoint=d5c695d2691caf670f64263c52283805b11afd7e
observe_revision=edc6b9c510165f3d161739eed32e0a9b21cf3a41
base=ml/artifacts/model_conditional_joint_step_v1
output="$HOME/walletguard-vm-handoff-d5c695d.tar.gz"

if [[ -e "$output" || -e "$output.sha256" || -e "$output.partial" ]]; then
    printf 'An export already exists at %s or a related path. Preserve it.\n' "$output" >&2
    exit 1
fi

step_paths=(
    "$base.joblib"
    "$base.json"
    eval/runs/augmented-joint-step-v1-cal
    eval/runs/augmented-joint-step-v1-test
    eval/runs/augmented-joint-step-v1-kernel
)
joint_paths=(
    ml/artifacts/model_conditional_joint_v1.joblib
    ml/artifacts/model_conditional_joint_v1.json
    eval/runs/augmented-joint-v1
    eval/runs/augmented-joint-v1-test
    eval/runs/augmented-joint-v1-kernel
)
observe_paths=(eval/runs/g4-observe/g4-observe-ZwDsPvHR)

for path in "${step_paths[@]}"; do test -e "$step/$path"; done
for path in "${joint_paths[@]}"; do test -e "$joint/$path"; done
for path in "${observe_paths[@]}"; do test -e "$observe/$path"; done
git -C "$step" cat-file -e "$checkpoint^{commit}"
git -C "$observe" merge-base --is-ancestor "$observe_revision" HEAD
git -C "$observe" merge-base --is-ancestor "$checkpoint" HEAD

(
    cd "$step"
    printf '%s  %s\n' \
        10e6d6c7191c919153d961c617a32392fe51732d6aabfeebb2e7bf5bfb16305a "$base.joblib" \
        f9a2fe9bbdc540354be965da32d63ed9157892ecb0a25269da0f574997b36b28 "$base.json" |
        sha256sum -c -
)

stage=$(mktemp -d "$HOME/.walletguard-handoff.XXXXXXXX")
mkdir "$stage/provenance"
cleanup() {
    rm -f -- "$stage/provenance/walletguard-vm.bundle"
    rmdir -- "$stage/provenance" "$stage"
}
trap cleanup EXIT
git -C "$observe" bundle create "$stage/provenance/walletguard-vm.bundle" HEAD
git -C "$observe" bundle verify "$stage/provenance/walletguard-vm.bundle"

tar -czf "$output.partial" \
    -C "$stage" provenance/walletguard-vm.bundle \
    -C "$step" "${step_paths[@]}" \
    -C "$joint" "${joint_paths[@]}" \
    -C "$observe" "${observe_paths[@]}"
tar -tzf "$output.partial" > /dev/null
mv -- "$output.partial" "$output"
(
    cd "$HOME"
    archive=${output##*/}
    sha256sum "$archive" >"$archive.sha256"
)
printf 'HANDOFF %s\nCHECKSUM %s.sha256\n' "$output" "$output"
