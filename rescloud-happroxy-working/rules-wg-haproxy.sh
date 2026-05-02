#!/bin/bash
# /etc/iptables/rules-wg-haproxy.sh
# Apply with: iptables-restore < /etc/iptables/rules.v4
# or run this script directly.

WG_IFACE="wg3"
ETH_IFACE="eth0"
HAPROXY_PORT="8443"
WG_NET="10.10.8.0/22"      # adjust to your wg3 subnet
UPSTREAM_PROXY_PORT="7070"

# ── Flush relevant chains ──────────────────────────────────────────
iptables -t nat    -F
iptables -t mangle -F
iptables           -F FORWARD

# ── Enable IP forwarding ───────────────────────────────────────────
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv4.conf.all.route_localnet=1  # allow REDIRECT to loopback

# ─────────────────────────────────────────────────────────────────────
# 1. WireGuard: allow UDP 55555 inbound on wg3
# ─────────────────────────────────────────────────────────────────────
iptables -A INPUT  -i "$WG_IFACE" -p udp --dport 55555 -j ACCEPT
iptables -A OUTPUT -o "$WG_IFACE" -p udp --sport 55555 -j ACCEPT

# ─────────────────────────────────────────────────────────────────────
# 2. REDIRECT HTTPS from wg3 clients → HAProxy on :8443
#    Only intercept NEW connections; skip already-established.
# ─────────────────────────────────────────────────────────────────────
iptables -t nat -A PREROUTING \
    -i "$WG_IFACE" \
    -p tcp --dport 443 \
    -m conntrack --ctstate NEW \
    -j REDIRECT --to-port "$HAPROXY_PORT"

# Mark the redirected flow with CONNMARK keyed to source IP
# so sticky logic in HAProxy is reinforced at kernel level
iptables -t mangle -A PREROUTING \
    -i "$WG_IFACE" \
    -p tcp --dport 443 \
    -m conntrack --ctstate NEW \
    -j CONNMARK --set-mark 0x1

iptables -t mangle -A PREROUTING \
    -m connmark --mark 0x1 \
    -j CONNMARK --restore-mark

# ─────────────────────────────────────────────────────────────────────
# 3. Allow HAProxy → internet via eth0 (direct path)
# ─────────────────────────────────────────────────────────────────────
iptables -A OUTPUT  -o "$ETH_IFACE" -p tcp -m multiport --dports 443,80 -j ACCEPT
iptables -A INPUT   -i "$ETH_IFACE" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# MASQUERADE for outbound on eth0 (covers both direct and upstream-proxied)
iptables -t nat -A POSTROUTING \
    -o "$ETH_IFACE" \
    -j MASQUERADE

# ─────────────────────────────────────────────────────────────────────
# 4. Allow HAProxy → upstream proxy (proxy_domain.lst path)
# ─────────────────────────────────────────────────────────────────────
iptables -A OUTPUT -o "$ETH_IFACE" \
    -p tcp --dport "$UPSTREAM_PROXY_PORT" \
    -j ACCEPT

# ─────────────────────────────────────────────────────────────────────
# 5. Allow established/related return traffic back through wg3
# ─────────────────────────────────────────────────────────────────────
iptables -A FORWARD \
    -m conntrack --ctstate ESTABLISHED,RELATED \
    -j ACCEPT

iptables -A FORWARD \
    -i "$ETH_IFACE" -o "$WG_IFACE" \
    -m conntrack --ctstate ESTABLISHED,RELATED \
    -j ACCEPT

iptables -A FORWARD \
    -i "$WG_IFACE" -o "$ETH_IFACE" \
    -m conntrack --ctstate NEW,ESTABLISHED \
    -j ACCEPT

# ─────────────────────────────────────────────────────────────────────
# 6. Drop everything else from wg3 not HTTPS (optional hardening)
# ─────────────────────────────────────────────────────────────────────
iptables -A INPUT -i "$WG_IFACE" -p tcp --dport 443 -j ACCEPT   # pre-redirect catch
iptables -A INPUT -i "$WG_IFACE" -p tcp --dport 80 -j ACCEPT   # pre-redirect catch
iptables -A INPUT -i "$WG_IFACE" -j DROP

echo "Rules applied."
