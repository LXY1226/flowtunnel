#!/bin/sh

set -uf

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

usage() {
    printf '%s\n' "Usage: $0 install|remove <client.toml> [lan-zone=lan] [executable=/usr/bin/flowtunnel]" >&2
    exit 2
}

[ "$#" -ge 2 ] && [ "$#" -le 4 ] || usage
action=$1
config=$2
lan_zone=${3:-lan}
executable=${4:-/usr/bin/flowtunnel}
case "$action" in install|remove) ;; *) usage ;; esac
case "$lan_zone" in ''|*[!A-Za-z0-9_/.-]*) fail 'Invalid LAN zone name' ;; esac
case "$lan_zone" in [A-Za-z_.]*) ;; *) fail 'Invalid LAN zone name' ;; esac
[ "$lan_zone" != ftclient ] || fail 'The LAN zone must differ from ftclient'
[ "$(id -u)" = 0 ] || fail 'Run this script as root on OpenWrt with firewall4'
for command in uci jsonfilter fw4 flock mktemp cmp; do
    command -v "$command" >/dev/null 2>&1 || fail "Required command is missing: $command"
done
[ -f /etc/config/firewall ] || fail 'OpenWrt firewall configuration is missing'
[ -f "$config" ] || fail 'Client configuration is missing'
[ -x "$executable" ] || fail 'FlowTunnel executable is missing or not executable'

# Parser diagnostics can include TOML source lines containing the shared key.
metadata=$("$executable" check "$config" 2>/dev/null) || fail 'Native client configuration validation failed'
mode=$(jsonfilter -s "$metadata" -e '@.mode' 2>/dev/null) || fail 'Native check returned invalid JSON'
virtual_ip=$(jsonfilter -s "$metadata" -e '@.virtual_ip' 2>/dev/null) || fail 'Native check omitted virtual_ip'
lan_count=$(jsonfilter -s "$metadata" -e '@.lan_interfaces' 2>/dev/null) || fail 'Native check omitted lan_interfaces'
unset metadata
[ "$mode" = client ] || fail 'The configuration must select Linux client mode'
case "$virtual_ip" in ''|*[!0-9.]*) fail 'Native check returned invalid virtual_ip metadata' ;; esac
case "$lan_count" in ''|*[!0-9]*) fail 'Native check returned invalid lan_interfaces metadata' ;; esac
[ "$lan_count" -gt 0 ] 2>/dev/null || fail 'Configure lan_interfaces explicitly before installing gateway rules'

exec 9>/var/run/flowtunnel-firewall.lock || fail 'Cannot open the FlowTunnel firewall lock'
flock -n 9 || fail 'Another FlowTunnel firewall operation is running'
umask 077
work=$(mktemp -d /tmp/flowtunnel-firewall.XXXXXX) || fail 'Cannot create private UCI staging directory'
installed=0

u() {
    # Keep our saved changes separate from the administrator's UCI staging area.
    uci -q -t "$work" "$@"
}

clean_pending() {
    pending=$(uci -q changes firewall) || return 1
    [ -z "$pending" ]
}

unchanged() {
    clean_pending && cmp -s /etc/config/firewall "$work/before"
}

value_is() {
    actual=$(uci -q get "firewall.$1") || return 1
    [ "$actual" = "$2" ]
}

line_count_is() {
    section=$(uci -q show "firewall.$1") || return 1
    count=$(printf '%s\n' "$section" | wc -l)
    [ "$count" -eq "$2" ]
}

owned_sections() {
    value_is flowtunnel_client zone &&
    value_is flowtunnel_client.name ftclient &&
    value_is flowtunnel_client.device ft-client &&
    value_is flowtunnel_client.family ipv4 &&
    value_is flowtunnel_client.input ACCEPT &&
    value_is flowtunnel_client.output ACCEPT &&
    value_is flowtunnel_client.forward REJECT &&
    line_count_is flowtunnel_client 7 &&
    value_is flowtunnel_lan_to_client rule &&
    value_is flowtunnel_lan_to_client.name FlowTunnel-LAN-to-client &&
    value_is flowtunnel_lan_to_client.src "$lan_zone" &&
    value_is flowtunnel_lan_to_client.dest ftclient &&
    value_is flowtunnel_lan_to_client.family ipv4 &&
    value_is flowtunnel_lan_to_client.proto 'tcp udp' &&
    value_is flowtunnel_lan_to_client.dest_ip "$virtual_ip" &&
    value_is flowtunnel_lan_to_client.target ACCEPT &&
    line_count_is flowtunnel_lan_to_client 8 &&
    value_is flowtunnel_client_to_lan rule &&
    value_is flowtunnel_client_to_lan.name FlowTunnel-client-to-LAN &&
    value_is flowtunnel_client_to_lan.src ftclient &&
    value_is flowtunnel_client_to_lan.dest "$lan_zone" &&
    value_is flowtunnel_client_to_lan.family ipv4 &&
    value_is flowtunnel_client_to_lan.proto 'tcp udp' &&
    value_is flowtunnel_client_to_lan.src_ip "$virtual_ip" &&
    value_is flowtunnel_client_to_lan.target ACCEPT &&
    line_count_is flowtunnel_client_to_lan 8
}

stage_remove() {
    u delete firewall.flowtunnel_lan_to_client &&
    u delete firewall.flowtunnel_client_to_lan &&
    u delete firewall.flowtunnel_client
}

no_external_references() {
    current_sections=$(uci -q -X show firewall) || return 1
    references=$(printf '%s\n' "$current_sections" | sed -n "s/^firewall\.\([^.=]*\)\.\(src\|dest\)='ftclient'$/\1/p")
    for reference in $references; do
        case "$reference" in
            flowtunnel_lan_to_client|flowtunnel_client_to_lan) ;;
            *) return 1 ;;
        esac
    done
}

rollback_install() {
    installed=0
    if ! clean_pending || ! owned_sections || ! no_external_references; then
        printf '%s\n' 'Rollback refused: firewall changes or modified FlowTunnel sections require manual review' >&2
        return 1
    fi
    cp /etc/config/firewall "$work/before" || return 1
    stage_remove && unchanged && u commit firewall || return 1
    fw4 -q check && fw4 -q reload
}

cleanup() {
    status=$?
    trap - 0 HUP INT TERM
    if [ "$installed" = 1 ]; then
        if rollback_install; then
            printf '%s\n' 'Removed the newly installed FlowTunnel sections and reloaded firewall4' >&2
        else
            printf '%s\n' 'Rollback or firewall reload failed; review the FlowTunnel firewall sections before retrying' >&2
        fi
        status=1
    fi
    rm -f "$work/firewall" "$work/before"
    rmdir "$work" 2>/dev/null || :
    exit "$status"
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

clean_pending || fail 'Commit or revert pending firewall UCI changes before running this script'
cp /etc/config/firewall "$work/before" || fail 'Cannot record the current firewall configuration'
all_sections=$(uci -q -X show firewall) || fail 'Cannot read the firewall configuration'
zone_sections=$(printf '%s\n' "$all_sections" | sed -n 's/^firewall\.\([^.=]*\)=zone$/\1/p')
lan_matches=0
for section in $zone_sections; do
    name=$(uci -q get "firewall.$section.name") || continue
    if [ "$name" = "$lan_zone" ]; then
        lan_matches=$((lan_matches + 1))
        family=$(uci -q get "firewall.$section.family" || :)
        enabled=$(uci -q get "firewall.$section.enabled" || :)
        case "$family" in ''|any|all|'*'|inet|*4*) ;; *) fail 'The LAN zone must include IPv4' ;; esac
        case "$enabled" in ''|1|on|true|yes) ;; *) fail 'The LAN zone must be enabled' ;; esac
    fi
    if [ "$action" = install ] && [ "$name" = ftclient ]; then
        fail 'The ftclient zone already exists; no configuration was changed'
    fi
done
[ "$lan_matches" -eq 1 ] || fail 'Select one existing LAN zone by its exact name'

if [ "$action" = install ]; then
    for section in flowtunnel_client flowtunnel_lan_to_client flowtunnel_client_to_lan; do
        if uci -q get "firewall.$section" >/dev/null; then
            fail "Section $section already exists; no configuration was changed"
        fi
    done
    rule_sections=$(printf '%s\n' "$all_sections" | sed -n 's/^firewall\.\([^.=]*\)=rule$/\1/p')
    for section in $rule_sections; do
        name=$(uci -q get "firewall.$section.name" || :)
        case "$name" in
            FlowTunnel-LAN-to-client|FlowTunnel-client-to-LAN)
                fail 'A FlowTunnel rule name already exists; no configuration was changed'
                ;;
        esac
    done
    if fw4 -q device ft-client >/dev/null 2>&1; then
        fail 'ft-client is already covered by a firewall zone; no configuration was changed'
    fi
    no_external_references || fail 'Other sections already reference ftclient; no configuration was changed'
    # Reflected SYN packets from the TUN must reach the local kernel TCP proxy.
    u set firewall.flowtunnel_client=zone &&
    u set firewall.flowtunnel_client.name=ftclient &&
    u add_list firewall.flowtunnel_client.device=ft-client &&
    u set firewall.flowtunnel_client.family=ipv4 &&
    u set firewall.flowtunnel_client.input=ACCEPT &&
    u set firewall.flowtunnel_client.output=ACCEPT &&
    u set firewall.flowtunnel_client.forward=REJECT &&
    u set firewall.flowtunnel_lan_to_client=rule &&
    u set firewall.flowtunnel_lan_to_client.name=FlowTunnel-LAN-to-client &&
    u set "firewall.flowtunnel_lan_to_client.src=$lan_zone" &&
    u set firewall.flowtunnel_lan_to_client.dest=ftclient &&
    u set firewall.flowtunnel_lan_to_client.family=ipv4 &&
    u add_list firewall.flowtunnel_lan_to_client.proto=tcp &&
    u add_list firewall.flowtunnel_lan_to_client.proto=udp &&
    u set "firewall.flowtunnel_lan_to_client.dest_ip=$virtual_ip" &&
    u set firewall.flowtunnel_lan_to_client.target=ACCEPT &&
    u set firewall.flowtunnel_client_to_lan=rule &&
    u set firewall.flowtunnel_client_to_lan.name=FlowTunnel-client-to-LAN &&
    u set firewall.flowtunnel_client_to_lan.src=ftclient &&
    u set "firewall.flowtunnel_client_to_lan.dest=$lan_zone" &&
    u set firewall.flowtunnel_client_to_lan.family=ipv4 &&
    u add_list firewall.flowtunnel_client_to_lan.proto=tcp &&
    u add_list firewall.flowtunnel_client_to_lan.proto=udp &&
    u set "firewall.flowtunnel_client_to_lan.src_ip=$virtual_ip" &&
    u set firewall.flowtunnel_client_to_lan.target=ACCEPT || fail 'Cannot stage the FlowTunnel firewall sections'
else
    owned_sections || fail 'FlowTunnel sections do not match this client configuration and LAN zone; removal refused'
    no_external_references || fail 'Other firewall sections reference ftclient; removal refused'
    stage_remove || fail 'Cannot stage removal of the FlowTunnel firewall sections'
fi

unchanged || fail 'Firewall configuration changed during staging; no FlowTunnel changes were committed'
u commit firewall || fail 'Cannot commit the FlowTunnel firewall changes'
if [ "$action" = install ]; then
    installed=1
fi
fw4 -q check || fail 'firewall4 rejected the resulting configuration'
fw4 -q reload || fail 'firewall4 reload failed'
installed=0
printf '%s\n' "FlowTunnel firewall $action completed for LAN zone $lan_zone and virtual IP $virtual_ip"
