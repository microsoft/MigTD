#!/usr/bin/env bash
#
# find-port-candidates.sh — list source-only non-merge commits for review.
# Patch IDs and similar subjects point to history, not the current target code.
# Compare each patch with both tips before deciding to pick, adapt or skip it.
#
# Usage:
#   ./find-port-candidates.sh [--source REF] [--target REF] [--base REF]
#                             [--threshold N] [--full] [--sql]
#
#   --source REF     branch carrying the changes      (default: origin/integration)
#   --target REF     intel/main-based branch to port onto (default: current branch)
#   --base REF       only consider commits after this  (default: merge-base src/tgt)
#   --threshold N    minimum subject similarity percentage to show (default: 55)
#   --full           do not truncate subjects
#   --sql            emit only INSERTs for the session DB; all rows need review
#
set -euo pipefail

SOURCE="origin/integration"
TARGET=HEAD
BASE=""
THRESHOLD=55
FULL=0
EMIT_SQL=0

while [ $# -gt 0 ]; do
    case "$1" in
        --source) SOURCE="$2"; shift 2 ;;
        --target) TARGET="$2"; shift 2 ;;
        --base)   BASE="$2";   shift 2 ;;
        --threshold) THRESHOLD="$2"; shift 2 ;;
        --full)   FULL=1; shift ;;
        --sql)    EMIT_SQL=1; shift ;;
        -h|--help) sed -n '2,/^set -/ { /^#/p; }' "$0"; exit 0 ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
done

if [[ ! $THRESHOLD =~ ^([0-9]{1,2}|100)$ ]]; then
    echo "bad --threshold: expected 0-100" >&2
    exit 2
fi
SOURCE=$(git rev-parse --verify --end-of-options "$SOURCE^{commit}")
TARGET=$(git rev-parse --verify --end-of-options "$TARGET^{commit}")
if [[ -z $BASE ]]; then
    BASE=$(git merge-base "$SOURCE" "$TARGET")
else
    BASE=$(git rev-parse --verify --end-of-options "$BASE^{commit}")
    git merge-base --is-ancestor "$BASE" "$SOURCE" || { echo "base is not on source" >&2; exit 2; }
fi

if [[ $EMIT_SQL == 0 ]]; then
    echo "source : $SOURCE"
    echo "target : $TARGET"
    echo "base   : $BASE"
    echo "thresh : ${THRESHOLD}% subject similarity"
    echo
fi

SRC_TSV="$(mktemp)"; TGT_TSV="$(mktemp)"
trap 'rm -f "$SRC_TSV" "$TGT_TSV"' EXIT

git cherry "$TARGET" "$SOURCE" "$BASE" | while read -r flag sha; do
    subject=$(git show -s --format=%s "$sha")
    printf '%s\t%s\t%s\n' "$flag" "$sha" "$subject"
done > "$SRC_TSV"

git log --format='%H%x09%s' "$BASE..$TARGET" > "$TGT_TSV"

THRESHOLD="$THRESHOLD" FULL="$FULL" EMIT_SQL="$EMIT_SQL" \
python3 - "$SRC_TSV" "$TGT_TSV" <<'PY'
import os, re, sys

thr   = int(os.environ["THRESHOLD"])
full  = os.environ["FULL"] == "1"
emsql = os.environ["EMIT_SQL"] == "1"
src_f, tgt_f = sys.argv[1], sys.argv[2]

PREFIX = re.compile(r'^[a-z]+(\([^)]*\))?!?:\s*')   # strip conventional-commit type(scope):
STOP = set("""a an the to of for in on with and or not is are be add adds added
adding update updates updated use uses using fix fixes fixed feat feature refactor
chore docs test tests style ci build perf migtd support instead into via from this
that when then return returns make makes only also new""".split())

def toks(subj):
    s = PREFIX.sub('', subj.strip().lower())
    s = re.sub(r'[^a-z0-9]+', ' ', s)
    return {w for w in s.split() if w and w not in STOP and len(w) > 2}

def load(path, columns):
    rows = []
    with open(path) as fh:
        for line in fh:
            line = line.rstrip('\n')
            if not line:
                continue
            parts = line.split('\t', columns - 1)
            rows.append(parts)
    return rows

tgt = [(h, s, toks(s)) for h, s in load(tgt_f, 2)]

def jaccard(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)

def trunc(s, n):
    return s if full or len(s) <= n else s[:n-1] + "\u2026"

def escape(s):
    return s.replace("'", "''")

rows = load(src_f, 3)
if not emsql:
    print(f"{'#':>3}  {'SHA':<9} {'PID':<3} {'SIM':>4}  {'HINT':<10} SUBJECT")
    print("-" * 100)
for seq, (flag, sha, subj) in enumerate(rows, 1):
    st = toks(subj)
    best, bestsha, bestsubj = 0.0, "", ""
    for th, ts, tt in tgt:
        j = jaccard(st, tt)
        if j > best:
            best, bestsha, bestsubj = j, th, ts
    simpct = round(best * 100)
    hints = []
    if flag == '-':
        hints.append('patch-id')
    if bestsha and simpct >= thr:
        hints.append(f'subject {simpct}%: {bestsha}')
    if emsql:
        print("INSERT INTO picks(seq,hash,subject,status,note) VALUES"
              f"({seq},'{sha}','{escape(subj)}','review','{'; '.join(hints)}');")
        continue
    hint = 'patch-id' if flag == '-' else 'subject' if hints else 'none'
    print(f"{seq:>3}  {sha[:9]} {flag:<3} {simpct:>3}%  {hint:<10} {trunc(subj,52)}")
    if bestsha and simpct >= thr:
        print(f"     ~ subject: {bestsha[:9]} {trunc(bestsubj,70)}")
if not emsql:
    print("-" * 100)
    print(f"total={len(rows)}  Review every patch against both tips. PID '-' and SIM are hints only.")
PY
