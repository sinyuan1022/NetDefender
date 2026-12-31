#!/bin/bash

# NetDefender Setup Script (Ubuntu 20.04 以上)
# This script automates the installation and configuration of NetDefender with Snort
#   20.04 - 24.04 : Snort 2.9 from the Ubuntu repository
#   25.04+        : Ubuntu no longer ships Snort, so Snort 2.9 runs in an Ubuntu 24.04 container

# Color codes for output
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status()  { printf '%b[+]%b %s\n'     "$GREEN"  "$NC" "$1"; }
print_error()   { printf '%b[!]%b %s\n'     "$RED"    "$NC" "$1"; }
print_warning() { printf '%b[*]%b %s\n'     "$YELLOW" "$NC" "$1"; }
print_prompt()  { printf '%b[INPUT]%b %s\n' "$BLUE"   "$NC" "$1"; }
die() { print_error "$1"; exit 1; }

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    die "Please run this script as root or with sudo"
fi

# Check Ubuntu version
. /etc/os-release
if [[ "$ID" != "ubuntu" ]] || ! dpkg --compare-versions "$VERSION_ID" ge 20.04; then
    die "This script requires Ubuntu 20.04 or later (detected: ${PRETTY_NAME:-unknown})"
fi
print_status "Detected $PRETTY_NAME"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR" || die "Cannot enter $SCRIPT_DIR"
[ -f ./pigrelay.py ] || die "pigrelay.py not found in $SCRIPT_DIR"

# Ask for the interface first (the snort package needs it during installation)
ip -o link show | awk -F': ' '{sub(/@.*/, "", $2); if ($2 != "lo") print "    " $2}'
while true; do
    print_prompt "Enter the Setting interface name (e.g., ens33):"
    read -r INTERFACE || die "No input"
    if [[ -n "$INTERFACE" ]] && ip link show "$INTERFACE" &>/dev/null; then
        break
    fi
    print_error "Interface '$INTERFACE' does not exist. Try again."
done

export DEBIAN_FRONTEND=noninteractive

# Update package list
print_status "Updating package list..."
apt-get update || die "apt update failed"
apt-get install -y software-properties-common || die "Failed to install software-properties-common"
add-apt-repository -y universe || die "Failed to enable universe"
apt-get update || die "apt update failed"

# Install required packages
print_status "Installing required packages..."
apt-get install -y python3 python3-pip vim screen net-tools iproute2 || die "Failed to install packages"

if dpkg --compare-versions "$VERSION_ID" lt 25.04; then
    SNORT_MODE=native
else
    SNORT_MODE=docker
fi

# Stop a previous run so the script can be executed again
screen -S snort -X quit &>/dev/null || true

if [[ "$SNORT_MODE" == "native" ]]; then
    echo "snort snort/interface string $INTERFACE"          | debconf-set-selections
    echo "snort snort/address_range string 192.168.0.0/16"  | debconf-set-selections
    apt-get install -y snort || die "Failed to install snort"
    # The package starts its own Snort service; stop it to avoid running two copies
    systemctl disable --now snort &>/dev/null || true
    SNORT_CMD=(snort)
else
    IMAGE=netdefender-snort:2.9
    CONTAINER=netdefender-snort
    if ! command -v docker >/dev/null 2>&1; then
        apt-get install -y docker.io || die "Failed to install docker.io"
    fi
    systemctl enable --now docker || die "Failed to start Docker"

    print_status "Building Snort container image (first run takes a few minutes)..."
    docker build -t "$IMAGE" - <<'DOCKERFILE' || die "Failed to build the Snort image"
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y snort && rm -rf /var/lib/apt/lists/*
DOCKERFILE

    # Keep the config and rules on the host so they can be edited as usual
    if [[ ! -f /etc/snort/snort.conf ]]; then
        print_status "Copying default Snort configuration to /etc/snort ..."
        mkdir -p /etc/snort
        docker run --rm "$IMAGE" tar -C /etc/snort -cf - . | tar -C /etc/snort -xf - \
            || die "Failed to copy Snort configuration"
    fi
    docker rm -f "$CONTAINER" &>/dev/null || true
    DOCKER_RUN=(docker run --rm --network host
        --cap-add NET_ADMIN --cap-add NET_RAW
        -v /etc/snort:/etc/snort -v /tmp:/tmp)
    SNORT_CMD=("${DOCKER_RUN[@]}" --name "$CONTAINER" "$IMAGE" snort)
fi

# Set network interface to promiscuous mode
print_status "Setting $INTERFACE to promiscuous mode..."
if ! ip link set "$INTERFACE" up promisc on; then
    print_error "Failed to set promiscuous mode on $INTERFACE"
fi

# Test the configuration first: screen itself succeeds even when Snort fails
print_status "Testing Snort configuration..."
if ! "${SNORT_CMD[@]}" -T -i "$INTERFACE" -c /etc/snort/snort.conf >/tmp/snort_test.log 2>&1; then
    tail -n 20 /tmp/snort_test.log
    die "Snort configuration test failed (full log: /tmp/snort_test.log)"
fi

# Start Snort in screen session
print_status "Starting Snort in screen session..."
screen -dmS snort "${SNORT_CMD[@]}" -i "$INTERFACE" -A unsock -l /tmp -c /etc/snort/snort.conf
sleep 10
if ! screen -list | grep -q '\.snort'; then
    die "Failed to start Snort"
fi

# Modify pigrelay.py
print_status "Configuring pigrelay.py..."

# Prompt user for Controller IP
read -r -p "Enter Controller IP (default: 127.0.0.1): " CONTROLLER_IP
CONTROLLER_IP=${CONTROLLER_IP:-127.0.0.1}

sed -i "s/CONTROLLER_IP = .*/CONTROLLER_IP = '$CONTROLLER_IP'/g" ./pigrelay.py
print_status "Updated CONTROLLER_IP to $CONTROLLER_IP"

# Display the current configuration
print_status "Current pigrelay.py configuration:"
grep "CONTROLLER_IP" ./pigrelay.py

# Ask if user wants to run pigrelay.py now
read -p "Do you want to start pigrelay.py now? (y/n): " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    print_status "Starting pigrelay.py..."
    python3 pigrelay.py
else
    print_status "Setup complete!"
    print_status "To start pigrelay.py later, run:"
    echo "    cd $SCRIPT_DIR"
    echo "    sudo python3 pigrelay.py"
    echo
    print_status "To check Snort status, run:"
    echo "    sudo screen -r snort"
fi
