#!/usr/bin/env bash
# Check or update modules/xdp-tools (and its nested libbpf submodule) to the
# latest upstream stable release tag. Works on Linux, WSL, and Windows Git Bash.
# Never creates a git commit automatically; test the build before committing.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(git -C "$SCRIPT_DIR/.." rev-parse --show-toplevel 2>/dev/null || (cd -- "$SCRIPT_DIR/.." && pwd))"
SUBMODULE_REL="modules/xdp-tools"
SUBMODULE_DIR="$REPO_ROOT/$SUBMODULE_REL"

CHECK_ONLY=0
INCLUDE_PRERELEASE=0
FORCE=0
TARGET_TAG=""

usage() {
    cat <<'EOF'
Usage: scripts/update-xdp-tools.sh [OPTIONS]

Check or update modules/xdp-tools to the latest upstream stable release tag
(and sync its nested libbpf submodule). Leaves changes uncommitted so you can
build and verify before committing.

Options:
  --check                Check current vs latest upstream release without modifying anything.
  --tag <tag>            Checkout a specific upstream tag (e.g. v1.5.4).
  --include-prerelease   Include pre-release tags (-rc, -beta, -alpha) when picking latest.
  --force                Checkout even if modules/xdp-tools has uncommitted local changes.
  -h, --help             Show this help message.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --check)
            CHECK_ONLY=1
            shift
            ;;
        --tag)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "[ERROR] --tag requires a non-empty tag name." >&2
                exit 1
            fi
            TARGET_TAG="$2"
            shift 2
            ;;
        --include-prerelease)
            INCLUDE_PRERELEASE=1
            shift
            ;;
        --force)
            FORCE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if ! command -v git >/dev/null 2>&1; then
    echo "[ERROR] git is required." >&2
    exit 1
fi

REMOTE_URL="$(git -C "$REPO_ROOT" config --file "$REPO_ROOT/.gitmodules" --get "submodule.$SUBMODULE_REL.url" || true)"
if [ -z "$REMOTE_URL" ]; then
    echo "[ERROR] Could not find submodule.$SUBMODULE_REL.url in .gitmodules." >&2
    exit 1
fi

# Resolve current submodule commit (prefer live working tree if initialized, else gitlink).
CURRENT_COMMIT=""
CURRENT_DESC=""
if [ -e "$SUBMODULE_DIR/.git" ]; then
    CURRENT_COMMIT="$(git -C "$SUBMODULE_DIR" rev-parse HEAD 2>/dev/null || true)"
    CURRENT_DESC="$(git -C "$SUBMODULE_DIR" describe --tags --always 2>/dev/null || true)"
fi
if [ -z "$CURRENT_COMMIT" ]; then
    CURRENT_COMMIT="$(git -C "$REPO_ROOT" ls-tree HEAD "$SUBMODULE_REL" | awk '{print $3}')"
    CURRENT_DESC="${CURRENT_COMMIT:0:12} (not initialized)"
fi

# Pick target tag from upstream via git ls-remote (no curl/jq dependency).
if [ -z "$TARGET_TAG" ]; then
    if [ "$INCLUDE_PRERELEASE" -eq 1 ]; then
        TAG_REGEX='^v[0-9]+\.[0-9]+\.[0-9]+([.-].*)?$'
    else
        TAG_REGEX='^v[0-9]+\.[0-9]+\.[0-9]+$'
    fi
    TARGET_TAG="$(
        git ls-remote --tags --refs "$REMOTE_URL" \
            | awk '{sub("^refs/tags/", "", $2); print $2}' \
            | grep -E "$TAG_REGEX" \
            | awk -F'[.-]' '{
                maj = substr($1, 2) + 0
                min = $2 + 0
                pat = $3 + 0
                pre = ($4 == "" ? 1 : 0)
                printf "%09d.%09d.%09d.%d %s\n", maj, min, pat, pre, $0
            }' \
            | LC_ALL=C sort \
            | tail -n 1 \
            | awk '{print $2}'
    )"
    if [ -z "$TARGET_TAG" ]; then
        echo "[ERROR] Failed to discover any matching release tag from $REMOTE_URL." >&2
        exit 1
    fi
fi

# Resolve target commit (prefer peeled commit ^{} for annotated tags).
TARGET_REFS="$(git ls-remote --tags "$REMOTE_URL" "refs/tags/$TARGET_TAG" "refs/tags/$TARGET_TAG^{}")"
if [ -z "$TARGET_REFS" ]; then
    echo "[ERROR] Tag '$TARGET_TAG' was not found on $REMOTE_URL." >&2
    exit 1
fi
TARGET_COMMIT="$(printf '%s\n' "$TARGET_REFS" | awk '$2 ~ /\^\{\}$/ {print $1; found=1} END {if (!found) exit 1}' || printf '%s\n' "$TARGET_REFS" | awk 'NR==1 {print $1}')"

echo "Submodule : $SUBMODULE_REL"
echo "Upstream  : $REMOTE_URL"
echo "Current   : ${CURRENT_DESC:-unknown} (${CURRENT_COMMIT:0:12})"
echo "Target    : $TARGET_TAG (${TARGET_COMMIT:0:12})"

if [ -n "$CURRENT_COMMIT" ] && [ "$CURRENT_COMMIT" = "$TARGET_COMMIT" ]; then
    echo "Status    : already up to date."
    exit 0
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
    echo "Status    : update available ($TARGET_TAG)."
    echo "Next step : run 'make update-xdp-tools' or 'bash scripts/update-xdp-tools.sh --tag $TARGET_TAG'."
    exit 0
fi

# Ensure submodule is initialized before fetching/checking out.
if [ ! -e "$SUBMODULE_DIR/.git" ]; then
    echo "Initializing submodule $SUBMODULE_REL..."
    git -C "$REPO_ROOT" submodule update --init "$SUBMODULE_REL"
fi

if [ "$FORCE" -ne 1 ]; then
    DIRTY="$(git -C "$SUBMODULE_DIR" status --porcelain --ignore-submodules=untracked)"
    if [ -n "$DIRTY" ]; then
        echo "[ERROR] $SUBMODULE_REL has uncommitted local changes. Commit/stash them or pass --force." >&2
        exit 1
    fi
fi

echo "Fetching tags from $REMOTE_URL..."
git -C "$SUBMODULE_DIR" fetch --tags origin

echo "Checking out $TARGET_TAG..."
if [ "$FORCE" -eq 1 ]; then
    git -C "$SUBMODULE_DIR" checkout --force --detach "$TARGET_TAG"
else
    git -C "$SUBMODULE_DIR" checkout --detach "$TARGET_TAG"
fi

echo "Updating nested submodules (libbpf)..."
git -C "$SUBMODULE_DIR" submodule update --init --recursive

NEW_COMMIT="$(git -C "$SUBMODULE_DIR" rev-parse HEAD)"
LIBBPF_DESC="$(git -C "$SUBMODULE_DIR/lib/libbpf" describe --tags --always 2>/dev/null || echo unknown)"

cat <<EOF

Updated $SUBMODULE_REL to $TARGET_TAG (${NEW_COMMIT:0:12}, libbpf: $LIBBPF_DESC).
No git commit was created. Recommended verification before committing:
  1. make libxdp_clean && make libxdp && make
  2. make test && make check-configs
  3. sudo make check-verifier MEM_TIER=1g && sudo sh tests/check-variants.sh && sudo sh tests/check-policy-maps.sh

To revert if anything fails:
  git submodule update --init --recursive $SUBMODULE_REL
EOF
