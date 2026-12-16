#!/bin/sh
# The honeypot may answer inbound connections but never open its own.
set -e
BR=br-honeypot
iptables -N DOCKER-USER 2>/dev/null || true
add() { iptables -C "$@" 2>/dev/null || iptables -I "$@"; }
add DOCKER-USER -i "$BR" -m conntrack --ctstate NEW -j DROP
add INPUT -i "$BR" -m conntrack --ctstate NEW -j DROP
