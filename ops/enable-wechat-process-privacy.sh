#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

test "$(id -u)" = 0
test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
here=$(dirname -- "$(realpath -- "$0")")
exec 9>/run/lock/stickos-wechat-rollout.lock
flock -n 9

if bash "$here/verify-wechat-process-privacy.sh" >/dev/null 2>&1; then
    bash "$here/verify-wechat-process-privacy.sh"
    exit 0
fi

units=(mcp-hub.service mcp-wx.service)
declare -A pids swap
for unit in "${units[@]}"; do
    systemctl is-active --quiet "$unit"
    test "$(systemctl show -p User --value "$unit")" = "${unit%.service}"
    test "$(systemctl show -p ControlGroup --value "$unit")" = "/system.slice/$unit"
    pids[$unit]=$(systemctl show -p MainPID --value "$unit")
    test "${pids[$unit]}" -gt 0
    test "$(cat "/sys/fs/cgroup/system.slice/$unit/memory.swap.current")" = 0
    swap[$unit]=$(systemctl show -p MemorySwapMax --value "$unit")
    [[ ${swap[$unit]} =~ ^(infinity|[0-9]+)$ ]]
done

backup="/root/mcp-hub/backups/$(date -u +%Y%m%dT%H%M%SZ)/wechat-process-privacy"
test ! -e "$backup"
install -d -m 0700 "$backup"
for unit in "${units[@]}"; do
    directory="/etc/systemd/system/$unit.d"
    core="$directory/40-wechat-process-privacy.conf"
    resource="/etc/systemd/system.control/$unit.d/50-MemorySwapMax.conf"
    for file in "$core" "$resource"; do
        test ! -L "$file"
        if test -e "$file"; then
            test -f "$file"
            install -m 0600 "$file" "$backup/$unit.${file##*/}"
            stat -c '%a %u %g' -- "$file" >"$backup/$unit.${file##*/}.mode"
        fi
    done
    printf '%s\t%s\t%s\n' "$unit" "${pids[$unit]}" "${swap[$unit]}" >>"$backup/services.tsv"
done
touch "$backup/process-filters.tsv"

process_start() {
    awk '{ sub(/^.*[)] /, ""); print $20 }' "$1/stat"
}

restore_filters() {
    local unit pid started filter proc proc_fd
    while IFS=$'\t' read -r unit pid started filter; do
        if ! { exec {proc_fd}<"/proc/$pid"; } 2>/dev/null; then continue; fi
        proc="/proc/$$/fd/$proc_fd"
        if grep -Fqx "0::/system.slice/$unit" "$proc/cgroup" 2>/dev/null \
            && [[ $(process_start "$proc") == "$started" ]]; then
            printf '0x%s\n' "$filter" >"$proc/coredump_filter"
        fi
        exec {proc_fd}<&-
    done <"$backup/process-filters.tsv"
}

restore_file() {
    local unit=$1 file=$2 saved mode owner group
    saved="$backup/$unit.${file##*/}"
    if test -f "$saved"; then
        read -r mode owner group <"$saved.mode"
        install -m "$mode" -o "$owner" -g "$group" "$saved" "$file"
    else
        rm -f -- "$file"
    fi
}

rollback() {
    local result=$? unit
    trap - EXIT
    if (( result != 0 )); then
        set +e
        restore_filters
        for unit in "${units[@]}"; do
            systemctl set-property "$unit" "MemorySwapMax=${swap[$unit]}"
            restore_file "$unit" "/etc/systemd/system.control/$unit.d/50-MemorySwapMax.conf"
            restore_file "$unit" "/etc/systemd/system/$unit.d/40-wechat-process-privacy.conf"
        done
        systemctl daemon-reload
        printf 'Process privacy verification stopped. Saved settings are in %s\n' "$backup" >&2
    fi
    exit "$result"
}
trap rollback EXIT

{
    printf '[Service]\n'
    printf 'LimitCORE=0\n'
    printf 'CoredumpFilter=0x0\n'
} >"$backup/process-privacy.conf"
for unit in "${units[@]}"; do
    directory="/etc/systemd/system/$unit.d"
    install -d -m 0755 "$directory"
    install -m 0644 "$backup/process-privacy.conf" "$directory/40-wechat-process-privacy.conf"
    systemctl set-property "$unit" MemorySwapMax=0
done
systemctl daemon-reload

for unit in "${units[@]}"; do
    group="/system.slice/$unit"
    while IFS= read -r pid; do
        [[ $pid =~ ^[1-9][0-9]*$ ]]
        if ! { exec {proc_fd}<"/proc/$pid"; } 2>/dev/null; then continue; fi
        proc="/proc/$$/fd/$proc_fd"
        if ! grep -Fqx "0::$group" "$proc/cgroup" 2>/dev/null; then
            exec {proc_fd}<&-
            continue
        fi
        if ! started=$(process_start "$proc" 2>/dev/null) || ! filter=$(cat "$proc/coredump_filter" 2>/dev/null); then
            exec {proc_fd}<&-
            continue
        fi
        [[ $started =~ ^[0-9]+$ && $filter =~ ^[a-f0-9]{8}$ ]]
        printf '%s\t%s\t%s\t%s\n' "$unit" "$pid" "$started" "$filter" >>"$backup/process-filters.tsv"
        printf '0x0\n' >"$proc/coredump_filter"
        exec {proc_fd}<&-
    done <"/sys/fs/cgroup$group/cgroup.procs"
    test "$(systemctl show -p MainPID --value "$unit")" = "${pids[$unit]}"
done
bash "$here/verify-wechat-process-privacy.sh"
printf 'Saved prior process settings in %s\n' "$backup"
