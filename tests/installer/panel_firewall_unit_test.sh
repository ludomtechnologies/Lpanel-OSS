#!/usr/bin/env bash
set -euo pipefail

units="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../packaging/systemd/panel" && pwd)"
restore="$units/lpanel-panel-firewall.service"
agent="$units/lpanel-agent.service"

[[ "$(sed -n '/^\[Install\]$/,$p' "$restore" | grep -E '^(RequiredBy|WantedBy)=')" == 'WantedBy=sysinit.target' ]]
grep -Eq '^Before=(.* )?network-pre\.target( |$)' "$restore"
grep -Fxq 'Type=oneshot' "$restore"
grep -Fxq 'TimeoutStartSec=30s' "$restore"
grep -Fxq 'ExecStartPre=/usr/bin/touch /run/lpanel-firewall-boot-failed' "$restore"
grep -Fxq 'ExecStart=/opt/lpanel/firewall-boot/scripts/lpanel-system restore-panel-firewall' "$restore"
grep -Fxq 'ExecStartPost=/usr/bin/rm -f /run/lpanel-firewall-boot-failed' "$restore"
grep -Fxq 'After=lpanel-panel-firewall.service' "$agent"
if grep -Eq '^Requires=(.* )?lpanel-panel-firewall\.service( |$)' "$agent"; then exit 1; fi
