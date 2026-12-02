#!/bin/sh
# Vilyr one-line installer for OpenWrt 22.03 - 25.12+ (apk & opkg, BusyBox-safe)
set -eu

REPO="Vim-01/vilyr"
VERSION="${VILYR_VERSION:-latest}"
BIN_DIR="/usr/bin"
STATE_DIR="/etc/vilyr"
INIT_FILE="/etc/init.d/vilyrd"

while [ "$#" -gt 0 ]; do
	case "$1" in
		--version)
			VERSION="${2:?--version requires a value}"
			shift 2
			;;
		*)
			echo "Unknown option: $1" >&2
			exit 2
			;;
	esac
done

ARCH="$(uname -m)"
case "$ARCH" in
	x86_64|amd64)
		ASSET="vilyrd-linux-x86_64-musl"
		;;
	aarch64|arm64)
		ASSET="vilyrd-linux-aarch64-musl"
		;;
	armv7*)
		ASSET="vilyrd-linux-armv7-musleabihf"
		;;
	*)
		echo "Unsupported OpenWrt CPU architecture '$ARCH'." >&2
		echo "Supported architectures: x86_64, aarch64, armv7 (mips/mipsel unsupported due to upstream ring crate)." >&2
		exit 1
		;;
esac

if [ "$VERSION" = "latest" ]; then
	BASE_URL="https://github.com/$REPO/releases/latest/download"
else
	BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
fi

fetch_file() {
	url="$1"
	dest="$2"
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL "$url" -o "$dest"
	elif command -v uclient-fetch >/dev/null 2>&1; then
		uclient-fetch -qO "$dest" "$url"
	elif command -v wget >/dev/null 2>&1; then
		wget -qO "$dest" "$url"
	else
		echo "No downloader found (need curl, uclient-fetch, or wget)." >&2
		exit 1
	fi
}

pkg_install_one() {
	pkg="$1"
	if command -v apk >/dev/null 2>&1; then
		apk add "$pkg" >/dev/null 2>&1
	else
		opkg install "$pkg" >/dev/null 2>&1
	fi
}

echo "==> Installing firewall & policy-routing prerequisites (best-effort for kmods)..."
if command -v apk >/dev/null 2>&1 || command -v opkg >/dev/null 2>&1; then
	if command -v apk >/dev/null 2>&1; then
		apk update || true
	else
		opkg update || true
	fi
	if ! command -v nft >/dev/null 2>&1; then
		pkg_install_one nftables-json || pkg_install_one nftables || echo "  note: nft package unavailable (check repo feed)"
	fi
	for pkg in ip-full ca-bundle; do
		pkg_install_one "$pkg" || echo "  note: package '$pkg' could not be installed automatically"
	done
	for pkg in kmod-nft-nat kmod-nft-redir kmod-nft-fib kmod-nft-tproxy kmod-nft-socket; do
		pkg_install_one "$pkg" || echo "  note: optional package '$pkg' skipped (snapshot kernel or built-in)"
	done
	if ! command -v xray >/dev/null 2>&1; then
		pkg_install_one xray-core || true
	fi
else
	echo "Warning: neither apk nor opkg found; ensure nftables, ip-full, and xray are installed."
fi

TMP_BIN="/tmp/vilyrd.download.$$"
echo "==> Downloading $ASSET from $BASE_URL..."
fetch_file "$BASE_URL/$ASSET" "$TMP_BIN"
if [ ! -s "$TMP_BIN" ]; then
	echo "Downloaded binary is empty." >&2
	rm -f "$TMP_BIN"
	exit 1
fi

if [ -x "$INIT_FILE" ]; then
	"$INIT_FILE" stop >/dev/null 2>&1 || true
fi

mkdir -p "$BIN_DIR" "$STATE_DIR" "$STATE_DIR/runtime" "$STATE_DIR/backups"
chmod 700 "$STATE_DIR"
rm -f "$BIN_DIR/vilyrd"
mv "$TMP_BIN" "$BIN_DIR/vilyrd"
chmod 0755 "$BIN_DIR/vilyrd"
ln -sf "$BIN_DIR/vilyrd" "$BIN_DIR/vilyrctl"

cat > "$INIT_FILE" << 'EOF'
#!/bin/sh /etc/rc.common
# Vilyr — Edge Selective Router procd service (OpenWrt 22.03 - 25.12+)

START=95
STOP=10
USE_PROCD=1

BIN="/usr/bin/vilyrd"
STATE_DIR="/etc/vilyr"

start_service() {
	mkdir -p "$STATE_DIR" "$STATE_DIR/runtime" "$STATE_DIR/backups"
	chmod 700 "$STATE_DIR"
	procd_open_instance vilyrd
	procd_set_param command "$BIN" --state-dir "$STATE_DIR"
	procd_set_param respawn 3600 5 5
	procd_set_param term_timeout 10
	procd_set_param limits nofile="4096 4096"
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}

reload_service() {
	if [ -s "$STATE_DIR/runtime/vilyrd.pid" ]; then
		kill -HUP "$(cat "$STATE_DIR/runtime/vilyrd.pid")" 2>/dev/null || true
	fi
}
EOF
chmod 0755 "$INIT_FILE"

"$INIT_FILE" enable
"$INIT_FILE" start

if ! command -v xray >/dev/null 2>&1; then
	echo "WARNING: 'xray' binary not found in PATH; install xray-core before activating a tunnel."
fi

echo "==> Vilyr installed: $("$BIN_DIR/vilyrd" --version)"
echo "==> Open http://192.168.1.1:18443 (or your router LAN IP) to configure Vilyr."
