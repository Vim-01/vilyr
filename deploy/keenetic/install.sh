#!/bin/sh
# Vilyr Entware installer for Keenetic / Netcraze (KeeneticOS 4.x + Entware /opt)
set -eu

PATH="/opt/sbin:/opt/bin:$PATH"
REPO="Vim-01/vilyr"
VERSION="${VILYR_VERSION:-latest}"
BIN_DIR="/opt/sbin"
STATE_DIR="/opt/etc/vilyr"
INIT_FILE="/opt/etc/init.d/S99vilyrd"
HOOK_DIR="/opt/etc/ndm/netfilter.d"
HOOK_FILE="$HOOK_DIR/100-vilyr.sh"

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

if [ ! -x /opt/bin/opkg ]; then
	echo "Entware (/opt/bin/opkg) is required on Keenetic/Netcraze before installing Vilyr." >&2
	exit 1
fi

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
		echo "Unsupported Keenetic/Netcraze CPU architecture '$ARCH'." >&2
		echo "Supported: aarch64, armv7, x86_64 (MIPS models unsupported due to upstream ring crate)." >&2
		exit 1
		;;
esac

if [ "$VERSION" = "latest" ]; then
	BASE_URL="https://github.com/$REPO/releases/latest/download"
else
	BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
fi

echo "==> Installing Entware dependencies (iptables, ipset, ip-full, ca-bundle, curl)..."
/opt/bin/opkg update || true
for pkg in iptables ipset ip-full ca-bundle curl; do
	/opt/bin/opkg install "$pkg" || echo "  note: package '$pkg' skipped or already installed"
done
if ! command -v xray >/dev/null 2>&1 && [ ! -x /opt/sbin/xray ] && [ ! -x /opt/bin/xray ]; then
	/opt/bin/opkg install xray-core >/dev/null 2>&1 || true
fi

TMP_BIN="/opt/tmp/vilyrd.download.$$"
mkdir -p /opt/tmp
echo "==> Downloading $ASSET from $BASE_URL..."
curl -fsSL "$BASE_URL/$ASSET" -o "$TMP_BIN"
if [ ! -s "$TMP_BIN" ]; then
	echo "Downloaded binary is empty." >&2
	rm -f "$TMP_BIN"
	exit 1
fi

if [ -x "$INIT_FILE" ]; then
	"$INIT_FILE" stop >/dev/null 2>&1 || true
fi

mkdir -p "$BIN_DIR" "$STATE_DIR" "$STATE_DIR/runtime" "$STATE_DIR/backups" "$HOOK_DIR"
chmod 700 "$STATE_DIR"
rm -f "$BIN_DIR/vilyrd"
mv "$TMP_BIN" "$BIN_DIR/vilyrd"
chmod 0755 "$BIN_DIR/vilyrd"
ln -sf "$BIN_DIR/vilyrd" "$BIN_DIR/vilyrctl"

cat > "$INIT_FILE" << 'EOF'
#!/bin/sh
# Entware init script for Vilyr on Keenetic / Netcraze (/opt/etc/init.d/S99vilyrd)

PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin
DAEMON=/opt/sbin/vilyrd
STATE_DIR=/opt/etc/vilyr
PIDFILE="$STATE_DIR/runtime/vilyrd.pid"

load_netfilter_mods() {
	KDIR="/lib/modules/$(uname -r)"
	for mod in ip_set ip_set_hash_ip ip_set_hash_net xt_set xt_addrtype xt_socket xt_TPROXY; do
		for ext in .ko .ko.xz .ko.gz; do
			if [ -f "$KDIR/${mod}${ext}" ]; then
				insmod "$KDIR/${mod}${ext}" 2>/dev/null || true
				break
			fi
		done
	done
}

is_running() {
	if [ -s "$PIDFILE" ]; then
		pid="$(cat "$PIDFILE" 2>/dev/null)"
		[ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && return 0
	fi
	return 1
}

start() {
	if is_running; then
		echo "vilyrd already running (pid $(cat "$PIDFILE"))"
		return 0
	fi
	load_netfilter_mods
	mkdir -p "$STATE_DIR" "$STATE_DIR/runtime" "$STATE_DIR/backups"
	chmod 700 "$STATE_DIR"
	echo "Starting vilyrd..."
	if command -v logger >/dev/null 2>&1; then
		(
			"$DAEMON" --state-dir "$STATE_DIR" 2>&1 | logger -t vilyrd
		) </dev/null >/dev/null 2>&1 &
	else
		"$DAEMON" --state-dir "$STATE_DIR" </dev/null >/dev/null 2>&1 &
	fi
}

stop() {
	if [ -s "$PIDFILE" ]; then
		pid="$(cat "$PIDFILE" 2>/dev/null)"
		echo "Stopping vilyrd (pid $pid)..."
		kill -TERM "$pid" 2>/dev/null || true
		i=0
		while [ "$i" -lt 25 ]; do
			kill -0 "$pid" 2>/dev/null || break
			sleep 1
			i=$((i + 1))
		done
		kill -KILL "$pid" 2>/dev/null || true
		rm -f "$PIDFILE"
	else
		killall vilyrd 2>/dev/null || true
	fi
}

reload() {
	if is_running; then
		kill -HUP "$(cat "$PIDFILE")" 2>/dev/null || true
	else
		start
	fi
}

status() {
	if is_running; then
		"$DAEMON" status --state-dir "$STATE_DIR"
	else
		echo "vilyrd is stopped"
		return 1
	fi
}

case "${1:-}" in
	start)        start ;;
	stop)         stop ;;
	restart)      stop; sleep 1; start ;;
	reload)       reload ;;
	status|check) status ;;
	*)
		echo "Usage: $0 {start|stop|restart|reload|status|check}"
		exit 1
		;;
esac
EOF
chmod 0755 "$INIT_FILE"

cat > "$HOOK_FILE" << 'EOF'
#!/bin/sh
# KeeneticOS NDM netfilter hook (/opt/etc/ndm/netfilter.d/100-vilyr.sh)

[ -x /opt/sbin/vilyrctl ] || exit 0
/opt/sbin/vilyrctl reload-firewall --state-dir /opt/etc/vilyr >/dev/null 2>&1 || true
EOF
chmod 0755 "$HOOK_FILE"

# Load available netfilter modules before probing /proc/net/ip_tables_*
KDIR="/lib/modules/$(uname -r)"
for mod in ip_set ip_set_hash_ip ip_set_hash_net xt_set xt_addrtype xt_socket xt_TPROXY; do
	for ext in .ko .ko.xz .ko.gz; do
		if [ -f "$KDIR/${mod}${ext}" ]; then
			insmod "$KDIR/${mod}${ext}" 2>/dev/null || true
			break
		fi
	done
done

if grep -q "TPROXY" /proc/net/ip_tables_targets 2>/dev/null && grep -q "socket" /proc/net/ip_tables_matches 2>/dev/null; then
	echo "==> Kernel TPROXY + socket modules detected (Tproxy TCP+UDP/QUIC enabled)."
else
	echo "==> Note: xt_TPROXY/xt_socket not present; Vilyr will auto-run in Redirect mode (TCP + UDP leak guard)."
	echo "    For full UDP/QUIC TPROXY on Keenetic, enable the 'Netfilter kernel modules' OS component."
fi

"$INIT_FILE" restart
echo "==> Vilyr installed: $("$BIN_DIR/vilyrd" --version)"
echo "==> Open http://192.168.1.1:18443 (or your Keenetic LAN IP) to configure Vilyr."
