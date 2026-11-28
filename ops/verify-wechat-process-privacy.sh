#!/usr/bin/env bash
set -Eeuo pipefail

if (( $# == 0 )); then
    units=(mcp-wx.service mcp-hub.service)
elif (( $# == 1 )) && [[ $1 =~ ^stickos-wechat-privacy-test-[a-f0-9]+\.service$ ]]; then
    units=("$1")
else
    printf 'Usage: %s [isolated test service]\n' "${0##*/}" >&2
    exit 2
fi

test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
for unit in "${units[@]}"; do
    systemctl is-active --quiet "$unit"
    group=$(systemctl show -p ControlGroup --value "$unit")
    main=$(systemctl show -p MainPID --value "$unit")
    test "$group" = "/system.slice/$unit"
    test "$main" -gt 0
    root="/sys/fs/cgroup$group"
    test "$(cat "$root/memory.swap.max")" = 0
    test "$(cat "$root/memory.swap.current")" = 0
    test "$(systemctl show -p LimitCORE --value "$unit")" = 0
    checked=0
    while IFS= read -r pid; do
        [[ $pid =~ ^[1-9][0-9]*$ ]]
        if ! { exec {proc_fd}<"/proc/$pid"; } 2>/dev/null; then continue; fi
        proc="/proc/$$/fd/$proc_fd"
        if ! grep -Fqx "0::$group" "$proc/cgroup" 2>/dev/null; then
            exec {proc_fd}<&-
            continue
        fi
        test "$(cat "$proc/coredump_filter")" = 00000000
        awk '/^Max core file size / { found = 1; if ($5 != 0) exit 1 } END { if (!found) exit 1 }' "$proc/limits"
        exec {proc_fd}<&-
        if [[ $pid == "$main" ]]; then checked=1; fi
        printf '%s PID %s swap disabled, kernel dump filter zero, soft core limit zero\n' "$unit" "$pid"
    done <"$root/cgroup.procs"
    test "$checked" = 1
done
