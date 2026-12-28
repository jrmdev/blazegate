#!/bin/bash
config=${BLAZEGATE_CONFIG_PATH:-}
case $config in
    ''|/*) ;;
    '~/'*) config=$HOME/${config:2} ;;
    *) config=$PWD/$config ;;
esac
CDPATH= cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" || exit 1

console=$PWD/.venv/bin/blazegate-console
if [[ ! -x $console ]]; then
    printf 'Dashboard executable not found or not executable: %s\nInstall BlazeGate in the project .venv first.\n' "$console" >&2
    exit 1
fi

export BLAZEGATE_CONFIG_PATH="${config:-$PWD/blazegate.toml}"
export BLAZEGATE_DASHBOARD_HOST="${BLAZEGATE_DASHBOARD_HOST:-127.0.0.1}"
export BLAZEGATE_DASHBOARD_PORT="${BLAZEGATE_DASHBOARD_PORT:-5566}"
export BLAZEGATE_DASHBOARD_DEBUG=0

if [[ -z ${BLAZEGATE_DASHBOARD_PASSWORD:-} ]]; then
    printf 'Export BLAZEGATE_DASHBOARD_PASSWORD before running the privileged console.\n' >&2
    exit 1
fi
export BLAZEGATE_DASHBOARD_PASSWORD

if (( EUID == 0 )); then
    exec "$console"
fi
# Preserve console settings only, rather than passing the full environment to root.
exec sudo --preserve-env=BLAZEGATE_CONFIG_PATH,BLAZEGATE_DASHBOARD_HOST,BLAZEGATE_DASHBOARD_PORT,BLAZEGATE_DASHBOARD_DEBUG,BLAZEGATE_DASHBOARD_SECRET,BLAZEGATE_DASHBOARD_PASSWORD,BLAZEGATE_DASHBOARD_LOG,BLAZEGATE_DNSMASQ_LEASES -- "$console"
