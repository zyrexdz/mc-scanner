#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

APP="mc-scanner"
TOOL="motd"
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
COMMIT="${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo none)}"
DATE="${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
LDFLAGS="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${DATE}"

DIST_DIR="${DIST_DIR:-dist}"
OUT_DIR="${OUT_DIR:-build}"
GO_VERSION="${GO_VERSION:-1.27.5}"
GO_ROOT="${GO_ROOT:-$HOME/.local/go}"
PACKAGES=(. ./cmd/... ./internal/...)

usage() {
	cat <<EOF
Usage: ./build.sh [command]

Commands:
  all         Check, build for the host, and cross-compile (default)
  host        Check and build binaries for the current platform only
  dist        Cross-compile release archives into ${DIST_DIR}/
  check       gofmt, go vet, tests, and go build only
  clean       Remove ${OUT_DIR}/ and ${DIST_DIR}/
  help        Show this message

Works on Debian/Ubuntu, other Linux distros, macOS and Windows (Git Bash).
If Go is missing, build.sh downloads a checksum-verified toolchain into
${GO_ROOT} automatically (set GO_ROOT to change, GO_VERSION to pick a version).

Environment:
  VERSION     Version stamp (default: git describe)
  COMMIT      Commit stamp (default: git short SHA)
  DATE        Build timestamp (default: now, UTC)
  TARGETS     Space separated os/arch pairs for dist (default: linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64)
  OUT_DIR     Host build output directory (default: build)
  DIST_DIR    Release archive directory (default: dist)
  GO_BIN      Use this Go binary instead of searching or installing one
EOF
}

is_windows() {
	case "$(uname -s)" in
	MINGW* | MSYS* | CYGWIN*) return 0 ;;
	esac
	return 1
}

detect_go_platform() {
	local os arch
	os=$(uname -s | tr '[:upper:]' '[:lower:]')
	case "$os" in
	darwin) os="darwin" ;;
	linux) os="linux" ;;
	mingw* | msys* | cygwin*) os="windows" ;;
	*) echo "error: unsupported operating system: $os" >&2; exit 1 ;;
	esac
	arch=$(uname -m)
	case "$arch" in
	x86_64 | amd64) arch="amd64" ;;
	aarch64 | arm64) arch="arm64" ;;
	armv7l | armv6l) arch="armv6l" ;;
	*) echo "error: unsupported architecture: $arch" >&2; exit 1 ;;
	esac
	echo "${os}-${arch}"
}

fetch_go() {
	local platform archive url expected actual tmp parent
	platform=$(detect_go_platform)
	archive="go${GO_VERSION}.${platform}.tar.gz"
	url="https://dl.google.com/go/${archive}"
	expected=$(curl -fsSL --max-time 30 "https://dl.google.com/go/${archive}.sha256" | tr -d '[:space:]')
	if [ -z "$expected" ]; then
		echo "error: could not fetch checksum for Go ${GO_VERSION} (${platform})" >&2
		exit 1
	fi

	parent=$(dirname "$GO_ROOT")
	mkdir -p "$parent"
	tmp=$(mktemp -d "${parent%/}/.go-install.XXXXXX")
	echo "==> Go not found, downloading Go ${GO_VERSION} for ${platform}"
	curl -fsSL --max-time 600 -o "$tmp/$archive" "$url"

	if command -v sha256sum >/dev/null 2>&1; then
		actual=$(sha256sum "$tmp/$archive" | awk '{print $1}')
	elif command -v shasum >/dev/null 2>&1; then
		actual=$(shasum -a 256 "$tmp/$archive" | awk '{print $1}')
	else
		echo "warning: no sha256 tool available, skipping checksum verification" >&2
		actual="$expected"
	fi
	if [ "$actual" != "$expected" ]; then
		rm -rf "$tmp"
		echo "error: Go archive checksum mismatch (expected $expected, got $actual)" >&2
		exit 1
	fi

	mkdir -p "$tmp/extract"
	tar -C "$tmp/extract" -xzf "$tmp/$archive"
	rm -rf "$GO_ROOT"
	mv "$tmp/extract/go" "$GO_ROOT"
	rm -rf "$tmp"
	echo "==> installed Go into ${GO_ROOT}"
}

require_go() {
	if [ -n "${GO_BIN:-}" ] && [ -x "${GO_BIN}" ]; then
		export PATH="$(dirname "$GO_BIN"):$PATH"
	fi
	if ! command -v go >/dev/null 2>&1 && [ -x "${GO_ROOT}/bin/go" ]; then
		export PATH="${GO_ROOT}/bin:$PATH"
	fi
	if ! command -v go >/dev/null 2>&1 && [ -x /usr/local/go/bin/go ]; then
		export PATH="/usr/local/go/bin:$PATH"
	fi
	if ! command -v go >/dev/null 2>&1; then
		fetch_go
		export PATH="${GO_ROOT}/bin:$PATH"
	fi
	if ! command -v go >/dev/null 2>&1; then
		echo "error: Go is still not available after install attempt" >&2
		exit 1
	fi
	local goversion
	goversion=$(go version)
	echo "==> using ${goversion}"
}

have_race() {
	if command -v gcc >/dev/null 2>&1 || command -v cc >/dev/null 2>&1; then
		return 0
	fi
	return 1
}

check() {
	require_go
	echo "==> gofmt"
	unformatted=$(gofmt -l .)
	if [ -n "$unformatted" ]; then
		echo "error: these files are not gofmt formatted:" >&2
		echo "$unformatted" >&2
		exit 1
	fi

	echo "==> go vet"
	go vet "${PACKAGES[@]}"

	if have_race; then
		echo "==> go test -race"
		go test -race -count=1 "${PACKAGES[@]}"
	else
		echo "==> go test (race detector unavailable without gcc, running plain tests)"
		go test -count=1 "${PACKAGES[@]}"
	fi

	echo "==> go build"
	go build "${PACKAGES[@]}"
}

build_host() {
	require_go
	local ext=""
	case "$(go env GOOS)" in
	windows) ext=".exe" ;;
	esac
	mkdir -p "$OUT_DIR"
	echo "==> building ${OUT_DIR}/${APP}${ext} (${VERSION})"
	CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o "${OUT_DIR}/${APP}${ext}" .
	echo "==> building ${OUT_DIR}/${TOOL}${ext} (${VERSION})"
	CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o "${OUT_DIR}/${TOOL}${ext}" ./cmd/motd
	echo "==> built ${OUT_DIR}/${APP}${ext} and ${OUT_DIR}/${TOOL}${ext}"
}

make_zip() {
	local src="$1"
	local dest="$2"
	dest="$(cd "$(dirname "$dest")" && pwd)/$(basename "$dest")"
	if command -v zip >/dev/null 2>&1; then
		(cd "$(dirname "$src")" && zip -qr "$dest" "$(basename "$src")")
		return
	fi
	if command -v python3 >/dev/null 2>&1 && python3 -c 'import zipfile' >/dev/null 2>&1; then
		python3 - "$src" "$dest" <<'PY'
import os, sys, zipfile
src, dest = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
    if os.path.isdir(src):
        base = os.path.dirname(src)
        for root, _, files in os.walk(src):
            for f in files:
                full = os.path.join(root, f)
                zf.write(full, os.path.relpath(full, base))
    else:
        zf.write(src, os.path.basename(src))
PY
		return
	fi
	if command -v 7z >/dev/null 2>&1; then
		7z a -tzip "$dest" "$src" >/dev/null
		return
	fi
	if command -v powershell.exe >/dev/null 2>&1; then
		local win_src win_dest
		win_src=$(cygpath -w "$src")
		win_dest=$(cygpath -w "$dest")
		powershell.exe -NoProfile -Command "Compress-Archive -Path '$win_src' -DestinationPath '$win_dest' -Force"
		return
	fi
	echo "warning: no zip tool found, writing tar.gz instead of .zip for $(basename "$src")" >&2
	tar -C "$(dirname "$src")" -czf "${dest%.zip}.tar.gz" "$(basename "$src")"
}

build_dist() {
	require_go
	local targets="${TARGETS:-linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64}"
	rm -rf "$DIST_DIR"
	mkdir -p "$DIST_DIR"
	local staging
	staging=$(mktemp -d "${DIST_DIR%/}/.staging.XXXXXX")
	trap 'rm -rf "$staging"' RETURN

	for target in $targets; do
		local goos="${target%/*}"
		local goarch="${target#*/}"
		local ext=""
		if [ "$goos" = "windows" ]; then
			ext=".exe"
		fi

		echo "==> ${goos}/${goarch}"
		local name="${APP}_${VERSION}_${goos}_${goarch}"
		local pkg="$staging/$name"
		mkdir -p "$pkg"

		GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 \
			go build -trimpath -ldflags "$LDFLAGS" -o "$pkg/${APP}${ext}" .
		GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 \
			go build -trimpath -ldflags "$LDFLAGS" -o "$pkg/${TOOL}${ext}" ./cmd/motd

		cp README.md LICENSE "$pkg/"

		if [ "$goos" = "windows" ]; then
			make_zip "$staging/$name" "$DIST_DIR/$name.zip"
		else
			tar -C "$staging" -czf "$DIST_DIR/$name.tar.gz" "$name"
		fi
	done

	local sums=()
	while IFS= read -r f; do
		sums+=("$f")
	done < <(cd "$DIST_DIR" && for f in *.tar.gz *.zip; do [ -e "$f" ] && printf '%s\n' "$f"; done)

	if [ "${#sums[@]}" -gt 0 ]; then
		if command -v sha256sum >/dev/null 2>&1; then
			(cd "$DIST_DIR" && sha256sum "${sums[@]}" > checksums.txt)
		elif command -v shasum >/dev/null 2>&1; then
			(cd "$DIST_DIR" && shasum -a 256 "${sums[@]}" > checksums.txt)
		fi
	fi

	echo "==> wrote ${DIST_DIR}/"
	ls -1 "$DIST_DIR"
}

clean() {
	rm -rf "$OUT_DIR" "$DIST_DIR" "${APP}" "${APP}.exe" "${TOOL}" "${TOOL}.exe"
	echo "==> cleaned"
}

cmd="${1:-all}"
case "$cmd" in
all)
	check
	build_host
	build_dist
	;;
host)
	check
	build_host
	;;
dist)
	build_dist
	;;
check)
	check
	;;
clean)
	clean
	;;
-h | --help | help)
	usage
	;;
*)
	echo "error: unknown command '${cmd}'" >&2
	usage >&2
	exit 1
	;;
esac