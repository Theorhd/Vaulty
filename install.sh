#!/bin/sh
set -eu

REPO="Theorhd/Vaulty"
BIN_NAME="vaulty"
INSTALL_DIR="${VAULTY_INSTALL_DIR:-$HOME/.local/bin}"
REQUESTED_VERSION="${VAULTY_VERSION:-}"

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'vaulty-install: error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1
}

download() {
    url="$1"
    dest="$2"
    if need_cmd curl; then
        curl -fsSL --proto '=https' --tlsv1.2 "$url" -o "$dest"
    elif need_cmd wget; then
        wget -q --https-only -O "$dest" "$url"
    else
        err "neither curl nor wget is installed"
    fi
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$os" in
        Darwin)
            case "$arch" in
                arm64 | aarch64) printf '%s\n' "aarch64-apple-darwin" ;;
                x86_64 | amd64) printf '%s\n' "x86_64-apple-darwin" ;;
                *) err "unsupported macOS architecture: $arch" ;;
            esac
            ;;
        Linux)
            case "$arch" in
                x86_64 | amd64) printf '%s\n' "x86_64-unknown-linux-gnu" ;;
                aarch64 | arm64) printf '%s\n' "aarch64-unknown-linux-gnu" ;;
                *) err "unsupported Linux architecture: $arch" ;;
            esac
            ;;
        *)
            err "unsupported OS: $os (on Windows, use install.ps1)"
            ;;
    esac
}

validate_tag() {
    tag="$1"
    case "$tag" in
        "" | *[!A-Za-z0-9._-]*)
            err "invalid release tag: '$tag'"
            ;;
    esac
}

resolve_latest_tag() {
    api_url="https://api.github.com/repos/${REPO}/releases/latest"
    tmp_json="$1"
    download "$api_url" "$tmp_json"
    tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp_json" | head -n 1)"
    if [ -z "$tag" ]; then
        err "could not determine latest release tag from GitHub"
    fi
    validate_tag "$tag"
    printf '%s\n' "$tag"
}

compute_sha256() {
    file="$1"
    if need_cmd sha256sum; then
        sha256sum "$file" | awk '{print $1}'
    elif need_cmd shasum; then
        shasum -a 256 "$file" | awk '{print $1}'
    else
        err "neither sha256sum nor shasum is installed (cannot verify archive checksum)"
    fi
}

main() {
    need_cmd tar || err "tar is required"
    need_cmd uname || err "uname is required"

    target="$(detect_target)"
    archive="vaulty-${target}.tar.gz"

    tmp_dir="$(mktemp -d)"
    cleanup() {
        rm -rf "$tmp_dir"
    }
    trap cleanup EXIT INT TERM

    if [ -n "$REQUESTED_VERSION" ]; then
        validate_tag "$REQUESTED_VERSION"
        tag="$REQUESTED_VERSION"
    else
        say "Resolving latest Vaulty release..."
        tag="$(resolve_latest_tag "$tmp_dir/release.json")"
    fi

    base_url="https://github.com/${REPO}/releases/download/${tag}"
    say "Downloading ${archive} (${tag})..."
    download "${base_url}/${archive}" "$tmp_dir/$archive"
    download "${base_url}/SHA256SUMS.txt" "$tmp_dir/SHA256SUMS.txt"

    expected="$(awk -v f="$archive" '$2 == f || $2 == "*"f {print $1; exit}' "$tmp_dir/SHA256SUMS.txt")"
    if [ -z "$expected" ]; then
        err "checksum entry for '${archive}' not found in SHA256SUMS.txt"
    fi
    actual="$(compute_sha256 "$tmp_dir/$archive")"
    if [ "$actual" != "$expected" ]; then
        err "SHA-256 mismatch for ${archive}: expected ${expected}, got ${actual}"
    fi
    say "Checksum verified (SHA-256)."

    tar -xzf "$tmp_dir/$archive" -C "$tmp_dir"
    [ -f "$tmp_dir/$BIN_NAME" ] || err "extracted archive does not contain '${BIN_NAME}'"

    mkdir -p "$INSTALL_DIR"
    dest="$INSTALL_DIR/$BIN_NAME"
    tmp_bin="$INSTALL_DIR/.${BIN_NAME}.tmp.$$"
    cp "$tmp_dir/$BIN_NAME" "$tmp_bin"
    chmod 755 "$tmp_bin"
    mv "$tmp_bin" "$dest"

    say "Installed ${BIN_NAME} ${tag} to ${dest}"

    case ":${PATH}:" in
        *":${INSTALL_DIR}:"*)
            say "Ready! Run: vaulty --help  |  vaulty doctor  |  vaulty"
            ;;
        *)
            say ""
            say "Note: ${INSTALL_DIR} is not in your PATH."
            say "Add it to your shell profile, for example:"
            say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
            ;;
    esac
}

main "$@"
