#!/bin/bash
config=${BLAZEGATE_CONFIG_PATH:-}
if (( $# )); then
    if [[ $# != 2 || $1 != --config || -z $2 ]]; then
        printf 'Usage: %s [--config PATH]\n' "${0##*/}" >&2
        exit 2
    fi
    config=$2
fi

# Resolve explicit config paths from the caller's directory, before changing cwd.
case $config in
    ''|/*) ;;
    '~/'*) config=$HOME/${config:2} ;;
    *) config=$PWD/$config ;;
esac
CDPATH= cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" || exit 1
config=${config:-$PWD/blazegate.toml}

# Match the dashboard's interpreter when the project virtualenv is installed.
python=python3
if [[ -x .venv/bin/python ]]; then
    python=$PWD/.venv/bin/python
fi

if (( EUID == 0 )); then
    exec "$python" -m blazegate --config "$config" start
fi
exec sudo -- "$python" -m blazegate --config "$config" start
