#!/usr/bin/env bash
# Run the real activation and firewall scripts with stubbed systemd and nft.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
test_root="$(mktemp -d)"
trap 'rm -rf -- "$test_root"' EXIT
mkdir "$test_root/bin"
export PATH="$test_root/bin:$PATH"

cat >"$test_root/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
name="${!#}"
case "$1" in
  daemon-reload) : ;;
  list-unit-files)
    if [[ -e "$fixture/systemd/$name" ]]; then
      if [[ -e "$fixture/enabled/$name" ]]; then state=enabled; else state=disabled; fi
      printf '%s %s\n' "$name" "$state"
    fi ;;
  list-units)
    if [[ -e "$fixture/active/$name" ]]; then printf '%s loaded active running\n' "$name"; fi ;;
  enable|disable|start|restart|reload|stop)
    action="$1"; shift
    for unit; do
      [[ "$unit" != --* ]] || continue
      [[ "$unit" == *.* ]] || unit="$unit.service"
      case "$action" in
        enable)
          touch "$fixture/enabled/$unit"
          if [[ "$unit" == *.timer && "$*" == *--now* ]]; then touch "$fixture/active/$unit"; fi ;;
        disable) rm -f "$fixture/enabled/$unit" ;;
        start|restart|reload)
          if [[ "$unit" == lpanel-node*.service ]]; then
            if [[ "$(cat "$fixture/opt/current/VERSION")" == 1.2.3 ]]; then
              cmp "$fixture/saved/lpanel.conf" "$fixture/etc/lpanel.conf"
              cmp "$fixture/saved/pki/node.key" "$fixture/etc/pki/node.key"
            else
              grep -Fxq 'LPANEL_NODE_LISTEN=10.0.0.20:7443' "$fixture/etc/lpanel.conf"
              grep -Fxq 'candidate key' "$fixture/etc/pki/node.key"
            fi
          fi
          if [[ "$unit" == lpanel-node-firewall.service ]]; then
            if [[ "$action" == restart && -e "$fixture/active/$unit" ]]; then
              "$fixture/usr/local/sbin/lpanel-node-firewall" remove
            elif [[ "$action" == reload ]]; then
              [[ -e "$fixture/active/$unit" ]]
            fi
            "$fixture/usr/local/sbin/lpanel-node-firewall" apply || exit 1
          fi
          if [[ "$unit" == lpanel-node.service && "$FAIL_BIND" == 1 &&
                "$(cat "$fixture/opt/current/VERSION")" == 1.2.4 ]]; then
            # Type=simple returns from restart before the process binds its port.
            rm -f "$fixture/active/$unit"
            touch "$fixture/bind-failed"
          else
            touch "$fixture/active/$unit"
          fi ;;
        stop)
          if [[ "$unit" == lpanel-node-firewall.service && -e "$fixture/active/$unit" ]]; then
            "$fixture/usr/local/sbin/lpanel-node-firewall" remove
          fi
          rm -f "$fixture/active/$unit" ;;
      esac
    done ;;
  *) exit 1 ;;
esac
STUB
cat >"$test_root/bin/nft" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
live="$fixture/live.nft"
case "$*" in
  '-n list table inet lpanel_node') cat -- "$live" ;;
  'list tables inet')
    if [[ -f "$live" ]]; then printf 'table inet lpanel_node\n'; fi ;;
  'delete table inet lpanel_node') rm -f -- "$live" ;;
  '-c -f '*) [[ -s "$3" ]] ;;
  '-f '*)
    batch="$2"
    grep -Fxq 'delete table inet lpanel_node' "$batch"
    case "$batch" in
      "$fixture/etc/node-firewall.nft")
        # Directly observe the file and the live table at the point of apply.
        [[ "$(stat -c %a "$batch")" == 640 ]]
        if [[ -e "$fixture/saved/live.nft" ]]; then cmp "$fixture/saved/live.nft" "$live"; fi
        if [[ "$scenario" == apply ]]; then touch "$fixture/apply-failed"; exit 1; fi ;;
      */restore.nft)
        if [[ "$scenario" == verify ]]; then exit 0; fi ;;
      *) exit 1 ;;
    esac
    sed -n '/^table inet lpanel_node {$/,$p' "$batch" >"$live.next"
    if [[ -s "$live.next" ]]; then /usr/bin/mv -- "$live.next" "$live"; else rm -f -- "$live" "$live.next"; fi ;;
  *) exit 1 ;;
esac
STUB
cat >"$test_root/bin/curl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
[[ -e "$fixture/active/lpanel-node.service" ]] || exit 7
version="$(cat "$fixture/opt/current/VERSION")"
case "$version" in
  1.2.3) [[ "${!#}" == http://127.0.0.1:745/health ]] ;;
  1.2.4) [[ "${!#}" == http://127.0.0.1:743/health ]] ;;
esac
printf '{"status":"ok","version":"%s"}\n' "$version"
STUB
cat >"$test_root/bin/mv" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$scenario" == partial && "${*: -2:1}" == "$fixture/etc/.node-install.candidate/lpanel.conf" ]]; then
  grep -Fxq 'candidate key' "$fixture/etc/pki/node.key"
  touch "$fixture/publish-failed"
  exit 1
fi
if [[ "$scenario" == persist && "${!#}" == "$fixture/etc/node-firewall.nft" &&
      "${*: -2:1}" == */.node-firewall.*/next ]]; then
  cmp "$fixture/saved/live.nft" "$fixture/live.nft"
  touch "$fixture/persist-failed"
  exit 1
fi
exec /usr/bin/mv "$@"
STUB
printf '#!/usr/bin/env bash\nexit 0\n' >"$test_root/bin/sleep"
chmod +x "$test_root/bin/"*

export scenario
for scenario in partial fresh previous persist apply verify successful; do
  export fixture="$test_root/$scenario" FAIL_BIND=1
  [[ "$scenario" != successful ]] || FAIL_BIND=0
  prefix="$fixture/opt"
  old="$prefix/releases/1.2.3"
  new="$prefix/releases/1.2.4"
  candidate="$fixture/etc/.node-install.candidate"
  mkdir -p "$fixture"/{etc/pki,systemd,active,enabled,usr/local/bin,usr/local/sbin}
  install -d -m 0700 "$candidate" "$candidate/pki"
  for release in "$old" "$new"; do
    mkdir -p "$release"/{bin,scripts,packaging/systemd/node}
    printf '%s\n' "${release##*/}" >"$release/VERSION"
    install -m 0755 "$test_root/bin/sleep" "$release/bin/lpanel-node"
    touch "$release/scripts/lpanel-update"
    sed -e "s|^ETC=.*|ETC=$fixture/etc|" -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
      "$ROOT/scripts/lpanel-node-firewall" >"$release/scripts/lpanel-node-firewall"
    chmod +x "$release/scripts/lpanel-node-firewall"
    cp "$ROOT/packaging/systemd/node/"* "$release/packaging/systemd/node/"
    sed -e "s|^PREFIX=.*|PREFIX=$prefix|" \
        -e "s|^ETC=.*|ETC=$fixture/etc|" \
        -e "s|^SYSTEMD_DIR=.*|SYSTEMD_DIR=$fixture/systemd|" \
        -e "s|/usr/local/|$fixture/usr/local/|g" \
        -e '/^\[\[ \$EUID -eq 0 \]\]/d' \
        "$ROOT/scripts/lpanel-activate" >"$release/scripts/lpanel-activate"
  done
  cat >"$candidate/lpanel.conf" <<'CONFIG'
LPANEL_ROLE=node
LPANEL_NODE_LISTEN=10.0.0.20:7443
LPANEL_NODE_HEALTH_LISTEN=127.0.0.1:743
LPANEL_PANEL_SOURCE_IPS=10.0.0.2
CONFIG
  chmod 0640 "$candidate/lpanel.conf"
  printf 'candidate release key\n' >"$candidate/release.pub"
  printf 'candidate key\n' >"$candidate/pki/node.key"
  printf 'candidate cert\n' >"$candidate/pki/node.pem"
  printf 'candidate CA\n' >"$candidate/pki/ca.pem"
  chmod 0600 "$candidate/pki/node.key"

  if [[ "$scenario" != partial && "$scenario" != fresh ]]; then
    ln -s "$old" "$prefix/current"
    cp "$old/packaging/systemd/node/"* "$fixture/systemd/"
    touch "$fixture/enabled/"lpanel-node{,-firewall}.service
    if [[ "$scenario" != apply ]]; then touch "$fixture/active/"lpanel-node{,-firewall}.service; fi
    printf 'LPANEL_ROLE=node\nLPANEL_NODE_LISTEN=10.0.0.10:7443\n' >"$fixture/etc/lpanel.conf"
    printf 'LPANEL_NODE_HEALTH_LISTEN=127.0.0.1:745\n' >"$fixture/etc/node-health.env"
    printf 'previous release key\n' >"$fixture/etc/release.pub"
    cp "$fixture/etc/lpanel.conf" "$fixture/etc/node-firewall.nft"
    chmod 0600 "$fixture/etc/lpanel.conf"
    for file in node.key node.pem ca.pem; do printf 'previous %s\n' "$file" >"$fixture/etc/pki/$file"; done
    chmod 0400 "$fixture/etc/pki/node.key"
    cp -a "$fixture/etc" "$fixture/saved"
    cp -a "$fixture/systemd" "$fixture/saved/systemd"
    cat >"$fixture/saved/live.nft" <<'RULES'
table inet lpanel_node {
  chain input {
    tcp dport 7443 ip saddr 10.0.0.9 counter packets 12 bytes 960 accept
  }
}
RULES
    cp "$fixture/saved/live.nft" "$fixture/live.nft"
  fi

  if bash "$new/scripts/lpanel-activate" --first-install --node-install-dir "$candidate" "$new" >"$fixture/output" 2>&1; then
    [[ "$scenario" == successful ]]
    [[ "$(readlink "$prefix/current")" == "$new" ]]
    grep -Fxq 'LPANEL_NODE_LISTEN=10.0.0.20:7443' "$fixture/etc/lpanel.conf"
    [[ "$(stat -c %a "$fixture/etc/lpanel.conf")" == 640 ]]
    grep -Fxq 'candidate release key' "$fixture/etc/release.pub"
    [[ -e "$fixture/active/lpanel-node.service" && -e "$fixture/active/lpanel-update.timer" ]]
    grep -Fq 'elements = { 10.0.0.2 }' "$fixture/live.nft"
    sed -n '/^table inet lpanel_node {$/,$p' "$fixture/etc/node-firewall.nft" | cmp - "$fixture/live.nft"
  else
    [[ "$scenario" != successful ]] || { cat "$fixture/output" >&2; exit 1; }
    if [[ "$scenario" == partial ]]; then
      [[ -e "$fixture/publish-failed" && ! -e "$fixture/bind-failed" ]]
    elif [[ "$scenario" == persist || "$scenario" == apply ]]; then
      [[ -e "$fixture/$scenario-failed" && ! -e "$fixture/bind-failed" ]]
    else
      [[ -e "$fixture/bind-failed" ]]
      grep -Fq 'health check failed for 1.2.4' "$fixture/output"
    fi
    if [[ -d "$fixture/saved" ]]; then
      [[ "$(readlink "$prefix/current")" == "$old" ]]
      for file in lpanel.conf release.pub node-health.env node-firewall.nft pki/node.key pki/node.pem pki/ca.pem; do
        cmp "$fixture/saved/$file" "$fixture/etc/$file"
        [[ "$(stat -c %a "$fixture/etc/$file")" == "$(stat -c %a "$fixture/saved/$file")" ]]
      done
      diff -r "$fixture/saved/systemd" "$fixture/systemd" -x 'lpanel-node.service.d' -x '.lpanel-unit-backup.*'
      [[ -e "$fixture/enabled/lpanel-node.service" && -e "$fixture/enabled/lpanel-node-firewall.service" ]]
      [[ ! -e "$fixture/enabled/lpanel-update.timer" ]]
      if [[ "$scenario" == verify ]]; then
        [[ ! -e "$fixture/active/lpanel-node.service" ]]
        grep -Fq 'could not restore and verify the live node firewall' "$fixture/output"
        ! grep -Fq 'rolled back to 1.2.3' "$fixture/output"
        [[ -n "$(find "$fixture/etc" -maxdepth 1 -name '.node-install-backup.*' -print -quit)" ]]
        continue
      fi
      if [[ "$scenario" == apply ]]; then
        [[ -z "$(ls -A "$fixture/active")" ]]
      else
        [[ -e "$fixture/active/lpanel-node.service" && -e "$fixture/active/lpanel-node-firewall.service" ]]
      fi
      cmp "$fixture/saved/live.nft" "$fixture/live.nft"
      grep -Fq 'rolled back to 1.2.3' "$fixture/output"
    else
      grep -Fq 'no previous release to roll back to' "$fixture/output"
      [[ ! -L "$prefix/current" && ! -e "$fixture/etc/lpanel.conf" && ! -e "$fixture/etc/node-health.env" &&
         ! -e "$fixture/etc/release.pub" &&
         ! -e "$fixture/etc/node-firewall.nft" && ! -e "$fixture/live.nft" && -z "$(ls -A "$fixture/etc/pki")" &&
         -z "$(ls -A "$fixture/active")" && -z "$(ls -A "$fixture/enabled")" ]]
    fi
  fi
  [[ -z "$(find "$fixture/etc" -maxdepth 1 -name '.node-install-backup.*' -print -quit)" ]]
done

printf 'Node activation configuration commit and rollback passed\n'
