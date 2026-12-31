#!/bin/bash

# NetDefender Setup Script (Ubuntu 20.04 以上)
# This script sets up the NetDefender environment with Open vSwitch, Docker, and the os-ken SDN controller

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status()  { printf '%b[INFO]%b %s\n'    "$GREEN"  "$NC" "$1"; }
print_error()   { printf '%b[ERROR]%b %s\n'   "$RED"    "$NC" "$1"; }
print_warning() { printf '%b[WARNING]%b %s\n' "$YELLOW" "$NC" "$1"; }
print_prompt()  { printf '%b[INPUT]%b %s\n'   "$BLUE"   "$NC" "$1"; }

# Check if running as root
if [[ $EUID -ne 0 ]]; then
   print_error "This script must be run as root"
   exit 1
fi

# Check Ubuntu version
. /etc/os-release
if [[ "$ID" != "ubuntu" ]] || ! dpkg --compare-versions "$VERSION_ID" ge 20.04; then
    print_error "This script requires Ubuntu 20.04 or later (detected: ${PRETTY_NAME:-unknown})"
    exit 1
fi
print_status "Detected $PRETTY_NAME"

# Check required files (same directory as this script)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
for f in imagecheck.py ovs.py; do
    if [[ ! -f "$f" ]]; then
        print_error "Missing $SCRIPT_DIR/$f"
        exit 1
    fi
done

print_status "Starting NetDefender setup..."

# Update and upgrade system
print_status "Updating system packages..."
export DEBIAN_FRONTEND=noninteractive
APT_OPTS=(-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)
apt-get update
# isc-dhcp-client, dhcpcd5, docker.io ... are in "universe" on some releases
apt-get install "${APT_OPTS[@]}" software-properties-common
add-apt-repository -y universe
apt-get update
apt-get upgrade "${APT_OPTS[@]}"

# Install required packages
print_status "Installing required packages..."
if dpkg -l ufw 2>/dev/null | grep -q '^ii'; then
    print_warning "iptables-persistent conflicts with ufw on Ubuntu; apt will remove ufw."
fi
echo "iptables-persistent iptables-persistent/autosave_v4 boolean false" | debconf-set-selections
echo "iptables-persistent iptables-persistent/autosave_v6 boolean false" | debconf-set-selections

PACKAGES=(
    openvswitch-switch netplan.io iproute2 iptables
    vim net-tools iptables-persistent isc-dhcp-client dhcpcd5
    htop ifmetric screen dnsmasq
    python3 python3-venv python3-pip
)
# Keep an existing Docker (e.g. docker-ce); docker.io would conflict with it
if ! command -v docker >/dev/null 2>&1; then
    PACKAGES+=(docker.io)
fi
apt-get install "${APT_OPTS[@]}" "${PACKAGES[@]}"

systemctl enable --now openvswitch-switch
systemctl enable --now docker
# Only the dhcpcd command is needed; its system-wide service would fight with netplan/networkd
systemctl disable --now dhcpcd.service 2>/dev/null || true

# Install Python packages into a virtualenv (works with PEP 668 on 23.04+)
print_status "Installing Python packages..."
VENV=/opt/netdefender/venv
if [[ ! -x "$VENV/bin/pip" ]]; then
    python3 -m venv --clear "$VENV"
fi
"$VENV/bin/pip" install --upgrade pip setuptools wheel
# os-ken must stay on 3.1.1: 4.0.0 removed the osken-manager command
"$VENV/bin/pip" install os-ken==3.1.1 docker scapy tabulate

# Docker network plugin (the image tag depends on the CPU architecture)
case "$(dpkg --print-architecture)" in
    amd64) PLUGIN_TAG="v2.8.1" ;;
    arm64) PLUGIN_TAG="v2.8.1-arm64" ;;
    *) print_error "The DHCP network plugin only supports amd64 and arm64"; exit 1 ;;
esac
PLUGIN="ghcr.io/claymore666/docker-net-dhcp:$PLUGIN_TAG"
mkdir -p /var/lib/net-dhcp   # required by the plugin before installing
if docker plugin inspect "$PLUGIN" >/dev/null 2>&1; then
    print_status "Docker plugin already exists: $PLUGIN"
    if [[ "$(docker plugin inspect -f '{{.Enabled}}' "$PLUGIN")" != "true" ]]; then
        docker plugin enable "$PLUGIN"
    fi
else
    docker plugin install "$PLUGIN" --grant-all-permissions
fi

# Run image check
print_status "Running image check..."
"$VENV/bin/python" imagecheck.py

# Create virtual ethernet pair
print_status "Creating virtual ethernet pair..."
if ! ip link show veth0 &>/dev/null && ! ip link show veth1 &>/dev/null; then
    echo "Creating veth pair: veth0 <-> veth1"
    ip link add veth0 type veth peer name veth1
else
    echo "veth0 or veth1 already exists, skipping creation."
fi

# Assign IP to veth0 if not already assigned
while true; do
    print_prompt "Enter IP/prefix for veth0 and gateway IP for DHCP clients (e.g., 192.168.100.1/24):"
    read -r VETH0_CIDR
    if [[ ! "$VETH0_CIDR" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[1-2][0-9]|3[0-2])$ ]]; then
        print_error "Invalid format. Try again."
        continue
    fi
    if ip addr show veth0 2>/dev/null | grep -qF "inet $VETH0_CIDR "; then
        print_warning "$VETH0_CIDR already assigned to veth0, skipping."
        break
    fi
    if ip addr add "$VETH0_CIDR" dev veth0; then
        print_status "Assigned $VETH0_CIDR to veth0."
        break
    else
        print_error "Failed to assign IP. Try again."
    fi
done

# Create bridge my-bridge if not exists
if ! ip link show my-bridge &>/dev/null; then
    echo "Creating bridge: my-bridge"
    ip link add my-bridge type bridge
else
    echo "Bridge my-bridge already exists, skipping creation."
fi
ip link set my-bridge up
if ! ip -o link show veth1 | grep -q "master "; then
    echo "Attaching veth1 to my-bridge"
    ip link set veth1 master my-bridge
else
    echo "veth1 is already attached to a bridge, skipping."
fi
ip link set veth0 up
ip link set veth1 up

# Configure iptables (-C avoids duplicate rules when re-running)
print_status "Configuring iptables..."
iptables -C FORWARD -i my-bridge -j ACCEPT 2>/dev/null || iptables -A FORWARD -i my-bridge -j ACCEPT
iptables -C FORWARD -o my-bridge -j ACCEPT 2>/dev/null || iptables -I FORWARD -o my-bridge -j ACCEPT
iptables -P FORWARD ACCEPT

# Enable IP forwarding (sysctl.d: newer releases may not ship /etc/sysctl.conf)
print_status "Enabling IP forwarding..."
echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-netdefender.conf
sysctl -p /etc/sysctl.d/99-netdefender.conf

# Configure dnsmasq
print_status "Configuring dnsmasq..."
DNSMASQ_PORT=0
DNSMASQ_INTERFACE=veth0
DNSMASQ_NO_DHCP_INTERFACE=br0
DNSMASQ_LOOPBACK=127.0.0.1
DNSMASQ_LISTEN="${VETH0_CIDR%/*}"
DNSMASQ_CONFIGURED=false
while [ "$DNSMASQ_CONFIGURED" = false ]; do
    print_prompt "Enter the DHCP range start IP (e.g., 192.168.100.2):"
    read -r DHCP_RANGE_START
    print_prompt "Enter the DHCP range end IP (e.g., 192.168.100.254):"
    read -r DHCP_RANGE_END
    print_prompt "Enter the DHCP subnet mask (e.g., 255.255.255.0):"
    read -r DHCP_SUBNET
    print_prompt "Enter DHCP lease time (number only or with h, e.g. 1, 12, 24h):"
    read -r DHCP_LEASE
    [[ "$DHCP_LEASE" =~ h$ ]] || DHCP_LEASE="${DHCP_LEASE}h"
    echo "Lease time: $DHCP_LEASE"
    print_prompt "Enter DHCP broadcast address (e.g., 192.168.100.255) or press Enter to auto-calculate:"
    read -r DHCP_BROADCAST
    if [ -z "$DHCP_BROADCAST" ]; then
        # Auto-calculate broadcast from listen address /24
        DHCP_BROADCAST=$(echo "$DNSMASQ_LISTEN" | awk -F. '{print $1"."$2"."$3".255"}')
        print_status "Auto-calculated broadcast: $DHCP_BROADCAST"
    fi
    print_prompt "Enter DHCP DNS servers (comma-separated, e.g., 8.8.8.8,8.8.4.4):"
    read -r DHCP_DNS_INPUT
    DHCP_DNS=$(echo "$DHCP_DNS_INPUT" | tr -d ' ')

    DNSMASQ_CONF="port=$DNSMASQ_PORT
interface=$DNSMASQ_INTERFACE
no-dhcp-interface=$DNSMASQ_NO_DHCP_INTERFACE
listen-address=$DNSMASQ_LISTEN
listen-address=$DNSMASQ_LOOPBACK
dhcp-range=$DHCP_RANGE_START,$DHCP_RANGE_END,$DHCP_SUBNET,$DHCP_LEASE
dhcp-option=3,$DNSMASQ_LISTEN
dhcp-option=28,$DHCP_BROADCAST
dhcp-option=6,$DHCP_DNS"

    echo ""
    print_warning "---- Preview: /etc/dnsmasq.conf ----"
    echo "$DNSMASQ_CONF"
    echo "------------------------------------"
    echo ""
    print_prompt "Apply this configuration? (y/n):"
    read -r CONFIRM
    if [[ "$CONFIRM" =~ ^[Yy]$ ]]; then
        echo "$DNSMASQ_CONF" > /etc/dnsmasq.conf
        print_status "dnsmasq.conf written successfully."
        DNSMASQ_CONFIGURED=true
    else
        print_warning "Configuration cancelled. Starting over..."
        echo ""
    fi
done

# ---------- netplan ----------
is_valid_mac() {
    [[ "${1:-}" =~ ^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$ ]]
}

# Ask match / set-name for one interface.
# Sets IF_ID (name used in netplan) and IF_OPTS (match/set-name YAML lines)
ask_interface_options() {
    local iface="$1" use_match use_setname mac="" setname="" detected
    IF_ID="$iface"
    IF_OPTS=""

    print_prompt "Do you want to add 'match' (by MAC) for $iface? (y/N):"
    read -r use_match
    print_prompt "Do you want to add 'set-name' for $iface? (y/N):"
    read -r use_setname

    if [[ "$use_setname" =~ ^[Yy]$ ]]; then
        print_prompt "Enter set-name value for $iface (e.g., uplink0):"
        read -r setname
    fi

    # netplan requires 'match' whenever 'set-name' is used
    if [[ "$use_match" =~ ^[Yy]$ || -n "$setname" ]]; then
        detected=$(cat "/sys/class/net/$iface/address" 2>/dev/null || true)
        while true; do
            print_prompt "Enter MAC address for $iface (Enter = ${detected:-none}):"
            read -r mac
            mac="${mac:-$detected}"
            if is_valid_mac "$mac"; then break; fi
            print_warning "Invalid MAC format. Please use aa:bb:cc:dd:ee:ff"
        done
        IF_OPTS+="      match:"$'\n'"        macaddress: \"$mac\""$'\n'
    fi

    if [[ -n "$setname" ]]; then
        IF_ID="$setname"   # bridges/OVS must reference the final name
        IF_OPTS+="      set-name: $setname"$'\n'
    fi
}

# Print a nameservers block from a comma-separated list
nameservers_yaml() {
    local dns list
    IFS=',' read -r -a list <<< "${1// /}"
    echo "      nameservers:"
    echo "        addresses:"
    for dns in "${list[@]}"; do
        echo "          - $dns"
    done
}

NETPLAN_FILE=/etc/netplan/01-network-manager-all.yaml
NETPLAN_TMP=$(mktemp)
trap 'rm -f "$NETPLAN_TMP"' EXIT

NETPLAN_CONFIGURED=false
while [ "$NETPLAN_CONFIGURED" = false ]; do
    print_status "Configuring netplan..."
    print_warning "Available network interfaces:"
    ip -o link show | awk -F': ' '{sub(/@.*/, "", $2); if ($2 != "lo") print $2}'

    print_prompt "Enter the primary network interface name for bridge (e.g., ens33, eth0):"
    read -r PRIMARY_INTERFACE
    ask_interface_options "$PRIMARY_INTERFACE"
    PRIMARY_ID="$IF_ID"
    PRIMARY_OPTS="$IF_OPTS"

    print_prompt "Enter the IP address for br0 bridge (e.g., 192.168.254.137/24):"
    read -r BR0_IP
    print_prompt "Enter the default gateway for br0 (e.g., 192.168.254.2):"
    read -r BR0_GATEWAY
    print_prompt "Enter DNS servers for br0 (comma-separated, e.g., 8.8.8.8,8.8.4.4):"
    read -r BR0_DNS

    print_prompt "Do you want to configure a secondary interface? (y/N):"
    read -r CONFIGURE_SECONDARY

    SECONDARY_YAML=""
    if [[ "$CONFIGURE_SECONDARY" =~ ^[Yy]$ ]]; then
        print_prompt "Enter the secondary network interface name (e.g., ens34, eth1):"
        read -r SECONDARY_INTERFACE
        ask_interface_options "$SECONDARY_INTERFACE"
        print_prompt "Enter the IP address for $SECONDARY_INTERFACE (e.g., 192.168.1.104/24):"
        read -r SECONDARY_IP
        print_prompt "Enter the default gateway for $SECONDARY_INTERFACE (e.g., 192.168.1.1):"
        read -r SECONDARY_GATEWAY
        print_prompt "Enter the metric for $SECONDARY_INTERFACE route (e.g., 100):"
        read -r SECONDARY_METRIC
        print_prompt "Enter DNS servers for $SECONDARY_INTERFACE (comma-separated, e.g., 8.8.8.8,8.8.4.4):"
        read -r SECONDARY_DNS

        SECONDARY_YAML="    $IF_ID:
${IF_OPTS}      addresses:
        - $SECONDARY_IP
$(nameservers_yaml "$SECONDARY_DNS")
      routes:
        - to: 0.0.0.0/0
          via: $SECONDARY_GATEWAY
          metric: $SECONDARY_METRIC"
    fi

    # "to: 0.0.0.0/0" is used because old netplan versions do not accept "to: default"
    {
        cat << YAML
network:
  version: 2
  renderer: networkd
  ethernets:
    $PRIMARY_ID:
${PRIMARY_OPTS}      dhcp4: no
YAML
        if [[ -n "$SECONDARY_YAML" ]]; then echo "$SECONDARY_YAML"; fi
        cat << YAML
  bridges:
    br0:
      interfaces: [$PRIMARY_ID]
      addresses:
        - $BR0_IP
$(nameservers_yaml "$BR0_DNS")
      routes:
        - to: 0.0.0.0/0
          via: $BR0_GATEWAY
      parameters:
        stp: false
        forward-delay: 0
      openvswitch:
        fail-mode: standalone
        protocols: [OpenFlow13]
        controller:
          addresses:
            - tcp:127.0.0.1:6653
YAML
    } > "$NETPLAN_TMP"

    echo ""
    print_status "Generated netplan configuration:"
    echo "========================================="
    cat "$NETPLAN_TMP"
    echo "========================================="
    echo ""
    print_prompt "Does this configuration look correct? (y/n):"
    read -r CONFIRM

    if [[ "$CONFIRM" =~ ^[Yy]$ ]]; then
        NETPLAN_CONFIGURED=true
        print_status "Configuration accepted, proceeding..."
    else
        print_warning "Configuration rejected, let's try again..."
        echo ""
    fi
done

# Move ALL old netplan files away: e.g. 50-cloud-init.yaml would override ours
BACKUP_DIR="/etc/netplan-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"
print_status "Backing up netplan files to $BACKUP_DIR"
find /etc/netplan -maxdepth 1 -name '*.yaml' -exec mv -t "$BACKUP_DIR" {} +
install -m 600 "$NETPLAN_TMP" "$NETPLAN_FILE"

restore_netplan() {
    rm -f "$NETPLAN_FILE"
    find "$BACKUP_DIR" -maxdepth 1 -name '*.yaml' -exec cp -p -t /etc/netplan {} +
}
if ! netplan generate; then
    print_error "netplan rejected the configuration; restoring the previous files."
    restore_netplan
    netplan generate
    exit 1
fi

# Stop cloud-init from recreating its netplan file on reboot
if [[ -d /etc/cloud/cloud.cfg.d ]]; then
    echo "network: {config: disabled}" > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
fi

# Apply netplan configuration
print_status "Applying netplan configuration (an SSH session may disconnect here)..."
systemctl enable systemd-networkd
systemctl restart systemd-networkd
netplan apply
ovs-vsctl --timeout=30 wait-until Bridge br0
ovs-vsctl set bridge br0 protocols=OpenFlow13

# Restart dnsmasq
print_status "Restarting dnsmasq service..."
systemctl enable dnsmasq
systemctl restart dnsmasq

# Configure DHCP on interfaces
print_status "Configuring DHCP on interfaces..."
timeout 60 dhclient veth1 || print_warning "dhclient veth1 failed, continuing..."
timeout 60 dhcpcd my-bridge || print_warning "dhcpcd my-bridge failed, continuing..."

# Create Docker network
print_status "Creating Docker network..."
if docker network inspect my-dhcp-net >/dev/null 2>&1; then
    print_warning "Docker network my-dhcp-net already exists, skipping."
    print_warning "If it uses an old plugin, run 'docker network rm my-dhcp-net' and re-run this script."
else
    docker network create -d "$PLUGIN" \
        --ipam-driver null \
        -o bridge=my-bridge \
        my-dhcp-net
fi

# Start os-ken controller in screen session
read -p "Do you want to start Ryu controller now? (y/n): " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    print_status "Starting Ryu controller..."
    screen -dmS osken "$VENV/bin/osken-manager" ovs.py
    sleep 3
    if screen -list | grep -q '\.osken'; then
        print_status "NetDefender setup completed successfully!"
        print_status "Ryu controller is running in a screen session named 'osken'"
        print_status "To attach to the session, use: screen -r osken"
    else
        print_error "Controller exited. Run it manually to see the error:"
        echo "    cd $SCRIPT_DIR && $VENV/bin/osken-manager ovs.py"
        exit 1
    fi
else
    print_status "Setup complete!"
    print_status "To start Ryu controller later, run:"
    echo "    cd $SCRIPT_DIR"
    echo "    sudo $VENV/bin/osken-manager ovs.py"
    echo
fi
