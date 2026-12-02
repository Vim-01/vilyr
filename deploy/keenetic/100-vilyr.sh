#!/bin/sh
# KeeneticOS NDM netfilter hook (/opt/etc/ndm/netfilter.d/100-vilyr.sh)
# Signals running vilyrd via debounced SIGUSR1 when NDM rebuilds iptables/ip6tables.

[ -x /opt/sbin/vilyrctl ] || exit 0
/opt/sbin/vilyrctl reload-firewall --state-dir /opt/etc/vilyr >/dev/null 2>&1 || true
