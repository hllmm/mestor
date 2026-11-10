#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 || ( "$2" != build && "$2" != test ) || "$(uname -s)" != Linux ]]; then
    printf 'Usage on native Linux: bash %s <sqlite-amalgamation-3540100.zip> <build|test> [cargo options]\n' "$0" >&2
    exit 2
fi

archive="$(realpath -- "$1")"
command="$2"
shift 2
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
sqlite_dir="$(mktemp -d)"
trap 'rm -f -- "$sqlite_dir"/{sqlite3.c,sqlite3.h,sqlite3.o,libsqlite3.a}; rmdir -- "$sqlite_dir"' EXIT

python3 - "$archive" "$sqlite_dir" <<'PY'
from hashlib import sha3_256
from io import BytesIO
from pathlib import Path
import sys
from zipfile import ZipFile

archive, output = map(Path, sys.argv[1:])
contents = archive.read_bytes()
expected = "92281c86e2957f9b9305890f9ac04204caa7b677cc868dc326d942689df28e30"
if sha3_256(contents).hexdigest() != expected:
    raise SystemExit("SQLite 3.54.1 amalgamation SHA3-256 mismatch")
with ZipFile(BytesIO(contents)) as source:
    for name in ("sqlite3.c", "sqlite3.h"):
        (output / name).write_bytes(source.read(f"sqlite-amalgamation-3540100/{name}"))
PY

# Match the Linux options of libsqlite3-sys 0.38.2's bundled build.
"${CC:-cc}" -O2 -fPIC -pthread -DSQLITE_CORE -DSQLITE_DEFAULT_FOREIGN_KEYS=1 \
    -DSQLITE_ENABLE_API_ARMOR -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_DBSTAT_VTAB \
    -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS5 \
    -DSQLITE_ENABLE_JSON1 -DSQLITE_ENABLE_LOAD_EXTENSION=1 -DSQLITE_ENABLE_MEMORY_MANAGEMENT \
    -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_STAT4 -DSQLITE_SOUNDEX -DSQLITE_THREADSAFE=1 \
    -DSQLITE_USE_URI -DHAVE_USLEEP=1 -DHAVE_ISNAN -DHAVE_LOCALTIME_R -D_POSIX_THREAD_SAFE_FUNCTIONS \
    -c "$sqlite_dir/sqlite3.c" -o "$sqlite_dir/sqlite3.o"
"${AR:-ar}" crs "$sqlite_dir/libsqlite3.a" "$sqlite_dir/sqlite3.o"

cd "$repo"
LIBSQLITE3_SYS_USE_PKG_CONFIG=1 SQLITE3_NO_PKG_CONFIG=1 \
    SQLITE3_STATIC=1 SQLITE3_LIB_DIR="$sqlite_dir" SQLITE3_INCLUDE_DIR="$sqlite_dir" \
    cargo "$command" --release --features release-accounts --locked -p mestor-server "$@"
