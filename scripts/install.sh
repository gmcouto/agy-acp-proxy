#!/bin/sh
# Install the latest agy-acp-proxy release binary from GitHub and add it to PATH.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/gmcouto/agy-acp-proxy/master/scripts/install.sh | sh
#
# Optional environment variables / flags:
#   AGY_ACP_PROXY_VERSION         / --version <tag>       Specific release tag (e.g. v0.1.0)
#   AGY_ACP_PROXY_INSTALL_DIR     / --install-dir <dir>   Target bin directory (default: $HOME/.local/bin)
#   AGY_ACP_PROXY_REPO            / --repo <owner/name>   GitHub repository (default: gmcouto/agy-acp-proxy)
#   AGY_ACP_PROXY_NO_MODIFY_PATH  / --no-modify-path      Do not modify shell profile files
#   AGY_ACP_PROXY_NO_T3_SETUP     / --no-t3-setup         Skip automatic T3 Code provider registration

set -eu

REPO="${AGY_ACP_PROXY_REPO:-gmcouto/agy-acp-proxy}"
VERSION="${AGY_ACP_PROXY_VERSION:-}"
INSTALL_DIR="${AGY_ACP_PROXY_INSTALL_DIR:-${HOME}/.local/bin}"
NO_MODIFY_PATH="${AGY_ACP_PROXY_NO_MODIFY_PATH:-0}"
NO_T3_SETUP="${AGY_ACP_PROXY_NO_T3_SETUP:-0}"
BIN_NAME="agy-acp-proxy"

usage() {
    cat <<'EOF'
Install agy-acp-proxy from GitHub Releases and add it to your PATH.

Usage:
  install.sh [OPTIONS]

Options:
  --version <tag>         Install a specific release tag (e.g. v0.1.0). Default: latest.
  --install-dir <dir>     Directory to install the binary into. Default: $HOME/.local/bin.
  --repo <owner/name>     GitHub repository. Default: gmcouto/agy-acp-proxy.
  --no-modify-path        Skip updating shell profile files for PATH.
  --no-t3-setup           Skip automatic T3 Code provider registration.
  -h, --help              Show this help message.

Environment variables:
  AGY_ACP_PROXY_VERSION
  AGY_ACP_PROXY_INSTALL_DIR
  AGY_ACP_PROXY_REPO
  AGY_ACP_PROXY_NO_MODIFY_PATH=1
  AGY_ACP_PROXY_NO_T3_SETUP=1
EOF
}

log() {
    printf '%s\n' "$*"
}

warn() {
    printf 'Warning: %s\n' "$*" >&2
}

die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        die "Required command not found: $1"
    fi
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --version)
                [ "$#" -ge 2 ] || die "--version requires a value"
                VERSION="$2"
                shift 2
                ;;
            --install-dir)
                [ "$#" -ge 2 ] || die "--install-dir requires a value"
                INSTALL_DIR="$2"
                shift 2
                ;;
            --repo)
                [ "$#" -ge 2 ] || die "--repo requires a value"
                REPO="$2"
                shift 2
                ;;
            --no-modify-path)
                NO_MODIFY_PATH="1"
                shift
                ;;
            --no-t3-setup)
                NO_T3_SETUP="1"
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "Unknown option: $1 (use --help for usage)"
                ;;
        esac
    done
}

detect_downloader() {
    if command -v curl >/dev/null 2>&1; then
        DOWNLOADER="curl"
    elif command -v wget >/dev/null 2>&1; then
        DOWNLOADER="wget"
    else
        die "Neither curl nor wget is installed. Please install one and retry."
    fi
}

download_file() {
    url="$1"
    dest="$2"
    if [ "$DOWNLOADER" = "curl" ]; then
        curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$dest" "$url"
    else
        wget -q -O "$dest" "$url"
    fi
}

resolve_latest_version() {
    latest_url="https://github.com/${REPO}/releases/latest"
    tag=""

    if [ "$DOWNLOADER" = "curl" ]; then
        effective_url="$(curl -fsSL --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$latest_url" 2>/dev/null || true)"
        case "$effective_url" in
            */releases/tag/*)
                tag="${effective_url##*/releases/tag/}"
                tag="${tag%%\?*}"
                tag="${tag%%#*}"
                ;;
        esac
    else
        # wget prints "Location: https://github.com/.../releases/tag/vX.Y.Z" on stderr with --spider
        location="$(wget --spider --max-redirect=0 "$latest_url" 2>&1 | sed -n 's/^[Ll]ocation: *\([^ ]*\).*/\1/p' | head -n 1 || true)"
        case "$location" in
            */releases/tag/*)
                tag="${location##*/releases/tag/}"
                tag="${tag%%\?*}"
                tag="${tag%%#*}"
                ;;
        esac
    fi

    if [ -z "$tag" ]; then
        api_url="https://api.github.com/repos/${REPO}/releases/latest"
        api_tmp="${TMP_DIR}/release.json"
        if download_file "$api_url" "$api_tmp" 2>/dev/null; then
            tag="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$api_tmp" | head -n 1 || true)"
        fi
    fi

    [ -n "$tag" ] || die "Could not determine the latest release version from ${latest_url}. Set AGY_ACP_PROXY_VERSION=vX.Y.Z and retry."
    printf '%s' "$tag"
}

normalize_version() {
    case "$1" in
        v*) printf '%s' "$1" ;;
        *)  printf 'v%s' "$1" ;;
    esac
}

detect_linux_libc() {
    # Prefer musl on musl-based distros (e.g. Alpine) or older glibc (< 2.28).
    ldd_out="$(ldd --version 2>&1 || true)"
    case "$ldd_out" in
        *musl*|*MUSL*)
            printf 'musl'
            return
            ;;
    esac

    # Check if only musl dynamic linker is present.
    if [ -e /lib/ld-musl-x86_64.so.1 ] || [ -e /lib/ld-musl-aarch64.so.1 ]; then
        if ! command -v ldd >/dev/null 2>&1; then
            printf 'musl'
            return
        fi
    fi

    # Release gnu binaries target glibc 2.28+. Fall back to musl if glibc is older.
    glibc_ver="$(printf '%s\n' "$ldd_out" | head -n 1 | sed -n 's/.* \([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')"
    if [ -n "$glibc_ver" ]; then
        glibc_major="${glibc_ver%%.*}"
        glibc_minor="${glibc_ver#*.}"
        if [ "$glibc_major" -lt 2 ] || { [ "$glibc_major" -eq 2 ] && [ "$glibc_minor" -lt 28 ]; }; then
            printf 'musl'
            return
        fi
    fi

    printf 'gnu'
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$os" in
        Linux)
            case "$arch" in
                x86_64|amd64)   arch="x86_64" ;;
                aarch64|arm64)  arch="aarch64" ;;
                *) die "Unsupported Linux architecture: ${arch}. Supported: x86_64, aarch64." ;;
            esac
            libc="$(detect_linux_libc)"
            printf '%s-unknown-linux-%s' "$arch" "$libc"
            ;;
        Darwin)
            case "$arch" in
                arm64|aarch64) arch="aarch64" ;;
                x86_64)
                    # If running under Rosetta 2 on Apple Silicon, prefer native arm64 binary.
                    if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || printf '0')" = "1" ]; then
                        arch="aarch64"
                    else
                        arch="x86_64"
                    fi
                    ;;
                *) die "Unsupported macOS architecture: ${arch}. Supported: arm64, x86_64." ;;
            esac
            printf '%s-apple-darwin' "$arch"
            ;;
        MINGW*|MSYS*|CYGWIN*)
            die "Windows shell detected (${os}). Run the PowerShell installer instead:
  irm https://raw.githubusercontent.com/${REPO}/master/scripts/install.ps1 | iex"
            ;;
        *)
            die "Unsupported operating system: ${os}."
            ;;
    esac
}

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$file" | awk '{print $NF}'
    else
        die "No SHA-256 verification tool found (need sha256sum, shasum, or openssl)."
    fi
}

verify_checksum() {
    archive_path="$1"
    archive_name="$2"
    checksums_path="$3"

    expected="$(awk -v name="$archive_name" '$2 == name || $2 == ("*" name) {print $1; exit}' "$checksums_path")"
    [ -n "$expected" ] || die "Checksum entry for ${archive_name} not found in SHA256SUMS."

    actual="$(compute_sha256 "$archive_path")"
    if [ "$actual" != "$expected" ]; then
        die "SHA-256 checksum mismatch for ${archive_name}!
  Expected: ${expected}
  Actual:   ${actual}"
    fi
}

path_contains() {
    case ":${PATH}:" in
        *":$1:"*) return 0 ;;
        *)        return 1 ;;
    esac
}

append_line_if_missing() {
    profile="$1"
    line="$2"
    dir="$(dirname "$profile")"
    mkdir -p "$dir"
    if [ -f "$profile" ] && grep -F "$INSTALL_DIR" "$profile" >/dev/null 2>&1; then
        return 1
    fi
    if [ -f "$profile" ]; then
        printf '\n# Added by agy-acp-proxy installer\n%s\n' "$line" >> "$profile"
    else
        printf '# Added by agy-acp-proxy installer\n%s\n' "$line" > "$profile"
    fi
    return 0
}

configure_path() {
    if path_contains "$INSTALL_DIR"; then
        return
    fi

    if [ "$NO_MODIFY_PATH" = "1" ]; then
        log ""
        log "Skipped PATH modification (--no-modify-path / AGY_ACP_PROXY_NO_MODIFY_PATH=1)."
        log "Add this directory to your PATH manually:"
        log "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        return
    fi

    shell_name="$(basename "${SHELL:-sh}")"
    updated_file=""
    reload_hint="export PATH=\"${INSTALL_DIR}:\$PATH\""

    case "$shell_name" in
        fish)
            fish_conf="${XDG_CONFIG_HOME:-${HOME}/.config}/fish/conf.d/agy-acp-proxy.fish"
            if append_line_if_missing "$fish_conf" "fish_add_path \"${INSTALL_DIR}\""; then
                updated_file="$fish_conf"
            fi
            reload_hint="fish_add_path \"${INSTALL_DIR}\""
            ;;
        zsh)
            zsh_rc="${ZDOTDIR:-${HOME}}/.zshrc"
            if append_line_if_missing "$zsh_rc" "export PATH=\"${INSTALL_DIR}:\$PATH\""; then
                updated_file="$zsh_rc"
            fi
            reload_hint="source \"${zsh_rc}\""
            ;;
        bash)
            if [ "$(uname -s)" = "Darwin" ]; then
                bash_profile="${HOME}/.bash_profile"
                if append_line_if_missing "$bash_profile" "export PATH=\"${INSTALL_DIR}:\$PATH\""; then
                    updated_file="$bash_profile"
                fi
                reload_hint="source \"${bash_profile}\""
            else
                bash_rc="${HOME}/.bashrc"
                if append_line_if_missing "$bash_rc" "export PATH=\"${INSTALL_DIR}:\$PATH\""; then
                    updated_file="$bash_rc"
                fi
                reload_hint="source \"${bash_rc}\""
            fi
            ;;
        *)
            profile_file="${HOME}/.profile"
            if append_line_if_missing "$profile_file" "export PATH=\"${INSTALL_DIR}:\$PATH\""; then
                updated_file="$profile_file"
            fi
            reload_hint="source \"${profile_file}\""
            ;;
    esac

    log ""
    if [ -n "$updated_file" ]; then
        log "Added ${INSTALL_DIR} to PATH in ${updated_file}."
    else
        log "${INSTALL_DIR} is already referenced in your shell profile."
    fi
    log "Restart your terminal or run:"
    log "  ${reload_hint}"
}

extract_json_string() {
    printf '%s\n' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n 1
}

configure_t3_provider() {
    bin_path="$1"
    T3_SETUP_STATUS="skipped"
    T3_DISPLAY_NAME="Antigravity Proxy"

    if [ -n "${AGY_ACP_PROXY_ACTIVE:-}" ]; then
        return
    fi

    if [ "$NO_T3_SETUP" = "1" ]; then
        log ""
        log "Skipped automatic T3 Code registration (--no-t3-setup / AGY_ACP_PROXY_NO_T3_SETUP=1)."
        return
    fi

    help_out="$("${bin_path}" install-shim --help 2>/dev/null || true)"
    case "$help_out" in
        *--register-t3*) ;;
        *)
            # Older release without --register-t3 (e.g. v0.1.0): silently skip auto-registration.
            T3_SETUP_STATUS="legacy"
            return
            ;;
    esac

    t3_out_file="${TMP_DIR}/t3_register.out"
    t3_err_file="${TMP_DIR}/t3_register.err"

    log ""
    if "${bin_path}" install-shim --register-t3 --if-t3-present --json >"$t3_out_file" 2>"$t3_err_file"; then
        t3_json="$(cat "$t3_out_file")"
        t3_action="$(extract_json_string "$t3_json" "t3_registration_action")"
        t3_instance="$(extract_json_string "$t3_json" "t3_instance_id")"
        t3_name="$(extract_json_string "$t3_json" "t3_display_name")"
        t3_settings="$(extract_json_string "$t3_json" "t3_settings_path")"
        [ -n "$t3_name" ] && T3_DISPLAY_NAME="$t3_name"
        [ -n "$t3_instance" ] || t3_instance="antigravity-proxy"

        t3_registered="0"
        case "$t3_json" in
            *'"t3_registered": true'*|*'"t3_registered":true'*) t3_registered="1" ;;
        esac

        case "$t3_action" in
            created)
                T3_SETUP_STATUS="registered"
                log "Registered '${T3_DISPLAY_NAME}' (${t3_instance}) in T3 Code (${t3_settings})."
                ;;
            updated)
                T3_SETUP_STATUS="registered"
                log "Updated '${T3_DISPLAY_NAME}' (${t3_instance}) in T3 Code (${t3_settings})."
                ;;
            already_current)
                T3_SETUP_STATUS="registered"
                log "T3 Code provider '${T3_DISPLAY_NAME}' (${t3_instance}) is already up to date (${t3_settings})."
                ;;
            skipped_not_detected)
                T3_SETUP_STATUS="skipped"
                log "T3 Code installation not detected; installed agy shim only (skipped automatic T3 registration)."
                ;;
            *)
                if [ "$t3_registered" = "1" ]; then
                    T3_SETUP_STATUS="registered"
                    log "Configured '${T3_DISPLAY_NAME}' (${t3_instance}) in T3 Code (${t3_settings})."
                else
                    T3_SETUP_STATUS="failed"
                    warn "Automatic T3 Code registration returned an unexpected response. Run 'agy-acp-proxy install-shim --register-t3' manually."
                fi
                ;;
        esac
    else
        T3_SETUP_STATUS="failed"
        t3_err_line="$(head -n 1 "$t3_err_file" 2>/dev/null || true)"
        if [ -n "$t3_err_line" ]; then
            warn "Automatic T3 Code registration failed: ${t3_err_line}"
        else
            warn "Automatic T3 Code registration failed. Run 'agy-acp-proxy install-shim --register-t3' manually."
        fi
    fi
}

stop_running_proxy() {
    candidate_bin="$1"
    existing_bin="$2"

    if [ -n "${AGY_ACP_PROXY_ACTIVE:-}" ]; then
        return
    fi

    help_out="$("${candidate_bin}" daemon stop --help 2>/dev/null || true)"
    case "$help_out" in
        *--drain-clients*)
            if ! "${candidate_bin}" daemon stop --drain-clients --force; then
                warn "Best-effort stop of running agy-acp-proxy failed; continuing installation."
            fi
            return
            ;;
    esac

    if [ -x "${existing_bin}" ]; then
        old_help_out="$("${existing_bin}" daemon stop --help 2>/dev/null || true)"
        case "$old_help_out" in
            *--drain-clients*)
                if ! "${existing_bin}" daemon stop --drain-clients --force; then
                    warn "Best-effort stop of running agy-acp-proxy failed; continuing installation."
                fi
                ;;
            *)
                if ! "${existing_bin}" daemon stop; then
                    warn "Best-effort stop of running agy-acp-proxy failed; continuing installation."
                fi
                ;;
        esac
    fi
}

main() {
    parse_args "$@"
    need_cmd uname
    need_cmd tar
    need_cmd mktemp
    detect_downloader

    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "${TMP_DIR}"' EXIT INT TERM

    target="$(detect_target)"
    if [ -n "$VERSION" ]; then
        version="$(normalize_version "$VERSION")"
    else
        log "Resolving latest release for ${REPO}..."
        version="$(resolve_latest_version)"
    fi

    pkg_dir="${BIN_NAME}-${version}-${target}"
    archive_name="${pkg_dir}.tar.gz"
    base_url="https://github.com/${REPO}/releases/download/${version}"
    archive_url="${base_url}/${archive_name}"
    checksums_url="${base_url}/SHA256SUMS"

    log "Installing ${BIN_NAME} ${version} (${target})..."
    download_file "$archive_url" "${TMP_DIR}/${archive_name}"
    download_file "$checksums_url" "${TMP_DIR}/SHA256SUMS"

    log "Verifying SHA-256 checksum..."
    verify_checksum "${TMP_DIR}/${archive_name}" "$archive_name" "${TMP_DIR}/SHA256SUMS"

    tar -xzf "${TMP_DIR}/${archive_name}" -C "${TMP_DIR}"

    extracted_bin="${TMP_DIR}/${pkg_dir}/${BIN_NAME}"
    [ -f "$extracted_bin" ] || die "Expected binary not found in archive: ${pkg_dir}/${BIN_NAME}"
    chmod 755 "$extracted_bin"

    stop_running_proxy "$extracted_bin" "${INSTALL_DIR}/${BIN_NAME}"

    mkdir -p "$INSTALL_DIR"
    staging_bin="${INSTALL_DIR}/.${BIN_NAME}.tmp.$$"
    cp "$extracted_bin" "$staging_bin"
    chmod 755 "$staging_bin"
    mv -f "$staging_bin" "${INSTALL_DIR}/${BIN_NAME}"

    installed_path="${INSTALL_DIR}/${BIN_NAME}"
    log "Installed ${BIN_NAME} to ${installed_path}"
    if [ -z "${AGY_ACP_PROXY_ACTIVE:-}" ]; then
        "${installed_path}" --version || warn "Binary installed, but '${installed_path} --version' returned a non-zero exit code."
    fi

    configure_path
    configure_t3_provider "$installed_path"

    log ""
    log "Next steps:"
    case "$T3_SETUP_STATUS" in
        registered)
            log "  1. Start the Web UI and add your Google accounts:  agy-acp-proxy ui"
            log "  2. Open T3 Code — '${T3_DISPLAY_NAME}' is already configured."
            ;;
        legacy)
            log "  1. Start the Web UI and add your Google accounts:  agy-acp-proxy ui"
            log "  2. Install the T3 Code shim:                       agy-acp-proxy install-shim --t3-profile auto"
            ;;
        failed)
            log "  1. Start the Web UI and add your Google accounts:  agy-acp-proxy ui"
            log "  2. Register the T3 Code provider manually:         agy-acp-proxy install-shim --register-t3"
            ;;
        *)
            log "  1. Start the Web UI and add your Google accounts:  agy-acp-proxy ui"
            log "  2. When using T3 Code, register the provider:      agy-acp-proxy install-shim --register-t3"
            ;;
    esac
}

main "$@"
