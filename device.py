
"""
EdgeGuard AI - Device Monitor
Single-file version

Install:
    pip install scapy plyer

Note:
    ARP traffic observe hona actual hotspot connection ka
    conclusive proof nahi hai.
"""

import socket
import threading

from scapy.all import (
    Ether,
    ARP,
    sniff,
    get_if_hwaddr,
    get_if_addr,
)

# Desktop notification support
try:
    from plyer import notification
    NOTIFY_READY = True
except Exception as e:
    print(f"[Warning] Desktop notifications unavailable: {e}")
    NOTIFY_READY = False


# =========================================================
# CONFIGURATION
# =========================================================

# Windows: "Wi-Fi"
# Linux:   "wlan0" / "wlp2s0"
INTERFACE = "Wi-Fi"

# Gateway ya doosre IPs ko yahan add kar sakte ho.
IGNORED_IPS = set()

# Optional MAC addresses to ignore.
IGNORED_MACS = set()


# =========================================================
# INTERNAL STATE
# =========================================================

_self_mac = None
_self_ip = None

_known_devices = {}
_lock = threading.RLock()


# Partial vendor database; unknown prefixes are expected.
_VENDOR_PREFIXES = {
    "F4:5C:89": "Apple",
    "AC:37:43": "Apple",
    "3C:06:30": "Apple",
    "D8:3C:69": "Samsung",
    "5C:AD:CF": "Samsung",
    "8C:79:67": "Samsung",
    "A0:C9:A0": "Xiaomi",
    "64:B4:73": "Xiaomi",
    "F4:F5:D8": "Google",
    "00:1A:11": "Google",
    "3C:5A:B4": "Google",
    "DC:A6:32": "Raspberry Pi",
    "B8:27:EB": "Raspberry Pi",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
}


# =========================================================
# HELPER FUNCTIONS
# =========================================================

def guess_vendor(mac):
    if not mac:
        return None

    return _VENDOR_PREFIXES.get(mac.upper()[:8])


def resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def setup_self_device(interface_name):
    """Laptop ki IP aur MAC ko notifications se exclude karo."""
    global _self_mac, _self_ip

    try:
        mac = get_if_hwaddr(interface_name).upper()
        ip = get_if_addr(interface_name)

        with _lock:
            _self_mac = mac
            _self_ip = ip
            IGNORED_MACS.add(mac)

            if ip and ip != "0.0.0.0":
                IGNORED_IPS.add(ip)

        print(f"[Monitor] Interface: {interface_name}")
        print(f"[Monitor] Laptop MAC: {mac}")
        print(f"[Monitor] Laptop IP: {ip}")

        return True

    except Exception as e:
        print(f"[Error] Interface setup failed: {e}")
        return False


def add_ignored_ip(ip):
    if ip:
        with _lock:
            IGNORED_IPS.add(ip)


def add_ignored_mac(mac):
    if mac:
        with _lock:
            IGNORED_MACS.add(mac.upper())


# =========================================================
# DEVICE DETECTION
# =========================================================

def check_new_device(pkt, on_new_device=None):
    """
    ARP packets se pehli baar observe hua MAC register karta hai.

    Dashboard callback:
        on_new_device(ip, mac, device_name)

    Same MAC ko repeat notification nahi milti.
    """

    if not pkt.haslayer(Ether) or not pkt.haslayer(ARP):
        return

    eth = pkt[Ether]
    arp = pkt[ARP]

    # ARP request/reply only
    if arp.op not in (1, 2):
        return

    mac = eth.src.upper()
    ip = arp.psrc

    if not mac or mac == "FF:FF:FF:FF:FF:FF":
        return

    # Ignore multicast source MACs
    try:
        first_octet = int(mac.split(":")[0], 16)
    except (ValueError, IndexError):
        return

    if first_octet & 1:
        return

    if not ip or ip == "0.0.0.0":
        return

    with _lock:
        if mac in IGNORED_MACS or ip in IGNORED_IPS:
            return

        # Existing device: update IP without a new notification
        if mac in _known_devices:
            _known_devices[mac]["ip"] = ip
            return

    # Do hostname lookup outside the lock
    hostname = resolve_hostname(ip)
    vendor = guess_vendor(mac)

    device_name = (
        hostname
        or (f"{vendor} Device" if vendor else "Unknown Device")
    )

    # Prevent duplicate registration from concurrent calls
    with _lock:
        if mac in _known_devices:
            _known_devices[mac]["ip"] = ip
            return

        _known_devices[mac] = {
            "ip": ip,
            "name": device_name,
        }

    print(
        f"[+] DEVICE DETECTED: {device_name} | "
        f"IP: {ip} | MAC: {mac}"
    )

    # Desktop notification
    if NOTIFY_READY:
        try:
            notification.notify(
                title="EdgeGuard AI - Device Detected",
                message=(
                    f"{device_name}\n"
                    f"IP: {ip}\n"
                    f"MAC: {mac}"
                ),
                app_name="EdgeGuard AI",
                timeout=6,
            )
        except Exception as e:
            print(f"[Warning] Notification failed: {e}")

    # Optional dashboard callback
    if callable(on_new_device):
        try:
            on_new_device(ip, mac, device_name)
        except Exception as e:
            print(f"[Warning] Dashboard callback failed: {e}")


# =========================================================
# DEVICE LIST
# =========================================================

def get_known_devices():
    with _lock:
        return [
            {
                "mac": mac,
                "ip": info["ip"],
                "name": info["name"],
            }
            for mac, info in _known_devices.items()
        ]


def clear_known_devices():
    """Memory history clear karo; next observation can notify again."""
    with _lock:
        _known_devices.clear()


# =========================================================
# START / STOP MONITOR
# =========================================================

def start_device_monitor(interface_name=INTERFACE,
                         on_new_device=None):
    """
    ARP packets sniff karna start karta hai.
    Scapy sniff() blocking hai; ise background thread mein chalana
    ho to threading.Thread se call karo.
    """

    if not setup_self_device(interface_name):
        print("[Error] Monitor start nahi hua.")
        return

    print(f"[Monitor] Listening on {interface_name}...")
    print("[Monitor] Stop karne ke liye Ctrl+C dabao.")

    try:
        sniff(
            iface=interface_name,
            filter="arp",
            prn=lambda pkt: check_new_device(
                pkt, on_new_device
            ),
            store=False,
        )
    except PermissionError:
        print("[Error] Packet capture ke liye required permissions nahi hain.")
    except Exception as e:
        print(f"[Error] Sniffer failed: {e}")


# =========================================================
# RUN THIS FILE DIRECTLY
# =========================================================

if __name__ == "__main__":
    start_device_monitor()
