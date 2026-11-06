#!/usr/bin/env bash
# Native Linux checks; no installer, privilege escalation, or service startup.
set -euo pipefail
umask 077

task_repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
task_root="${MESTOR_VALIDATION_ROOT:-$HOME/.cache/mestor-validation}"
mkdir -p "$task_root/logs"
export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_TOOLCHAIN=1.98.1
export CARGO_TARGET_DIR="$task_root/target"
task_target=x86_64-unknown-linux-gnu
cd "$task_repo"

if [[ "$(id -u)" == 0 ]]; then
    printf '%s\n' 'Run validation as an unprivileged Linux user.' >&2
    exit 1
fi
command -v gcc >/dev/null
command -v python3 >/dev/null
task_lock_before="$(sha256sum Cargo.lock)"
run_cargo() {
    local task_name="$1"
    shift
    if cargo "$@" >"$task_root/logs/$task_name.log" 2>&1; then
        printf '%s\n' "$task_name: passed"
    else
        local task_code=$?
        tail -n 40 "$task_root/logs/$task_name.log" >&2
        return "$task_code"
    fi
}

rustc --version
gcc --version | head -n 1
run_cargo linux-tests test --target "$task_target" -p mestor-protocol -p mestor-server -p mestor-service-channel --locked
run_cargo linux-clippy clippy --target "$task_target" -p mestor-protocol -p mestor-server -p mestor-service-channel --all-targets --locked -- -D warnings
run_cargo linux-release build --target "$task_target" -p mestor-server --bin mestor-server --release --locked
test "$task_lock_before" = "$(sha256sum Cargo.lock)"
task_binary="$CARGO_TARGET_DIR/$task_target/release/mestor-server"
"$task_binary" --help >"$task_root/logs/linux-help.txt"
file "$task_binary" >"$task_root/logs/linux-elf.txt"
ldd "$task_binary" >"$task_root/logs/linux-linkage.txt"
python3 - "$task_repo" "$task_root" "$task_binary" <<'PY'
import hashlib, json, pathlib, platform, re, subprocess, sys
repo, root, binary = map(pathlib.Path, sys.argv[1:])
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()
tests = (root / "logs/linux-tests.log").read_text()
report = {
    "scope": "Native Linux server/protocol/channel only; not Windows/Android or VPS qualification",
    "kernel": platform.release(),
    "rustc": subprocess.check_output(["rustc", "--version"], text=True).strip(),
    "gcc": subprocess.check_output(["gcc", "-dumpfullversion"], text=True).strip(),
    "lockSha256": digest(repo / "Cargo.lock"),
    "binarySha256": digest(binary),
    "binaryBytes": binary.stat().st_size,
    "testsPassed": sum(map(int, re.findall(r"test result: ok\. (\d+) passed", tests))),
    "clippyPassed": True,
    "releaseBuildPassed": True,
    "reports": {name: digest(root / "logs" / name) for name in
                ["linux-tests.log", "linux-clippy.log", "linux-release.log", "linux-elf.txt", "linux-linkage.txt"]},
}
(root / "linux-build-report.json").write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps(report, indent=2))
PY
