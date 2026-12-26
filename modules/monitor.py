"""
Network Performance Monitor Module.
Probes monitored institutional network hosts using ICMP ping,
calculates latency and packet loss, saves metrics to the database,
and invokes the anomaly detection engine.
"""

import os
import sys
import re
import time
import socket
import random
import ipaddress
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import config
import database
from modules import detector




def get_device_interface_status(device):
    """
    Infers or queries network interface status for a specific monitored device
    based on its IP address, reachability status, and ARP mapping.
    """
    ip = device.get("ip_address")
    status = device.get("status", "UNKNOWN")
    mac = device.get("mac_address") or "Unknown"
    dev_type = device.get("device_type", "Workstation")

    # Infer interface properties for the specific target device
    is_up = (status != "OFFLINE")
    speed = 1000 if dev_type in ("Router", "Switch", "Server") else 100

    interfaces = {
        f"eth0 ({ip})": {
            "is_up": is_up,
            "speed_mbps": speed,
            "mtu": 1500,
            "ip_address": ip,
            "mac_address": mac,
            "operational_status": status
        }
    }
    return interfaces


def ping_device(ip_address, count=None, timeout_sec=None, device_type="Workstation"):
    """
    Executes a standard ICMP ping on Windows/Linux:
    Parses latency (RTT in ms), packet loss percentage, and reachability status.
    """
    if getattr(config, 'SIMULATION_MODE', False):
        return {
            "ip": ip_address,
            "latency_ms": 12.5,
            "packet_loss": 0.0,
            "status": "ONLINE"
        }

    count = count or config.PING_PACKET_COUNT
    timeout_sec = timeout_sec or config.PING_TIMEOUT_SECONDS

    timeout_val = str(int(timeout_sec)) if os.name == 'nt' else str(max(1, int(timeout_sec)))
    cmd = ["ping", "-n" if os.name == 'nt' else "-c", str(count), "-w" if os.name == 'nt' else "-W", timeout_val, str(ip_address)]

    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout_sec * count + 4
        )
        output = proc.stdout
    except Exception as e:
        print(f"[Monitor] Error pinging {ip_address}: {e}")
        return {"ip": ip_address, "latency_ms": None, "packet_loss": 100.0, "status": "OFFLINE"}

    # Parse packet loss more precisely across Windows and Linux
    loss_match = re.search(r"(\d+(?:\.\d+)?)%\s*(?:packet\s*)?loss", output, re.IGNORECASE)
    if not loss_match:
        loss_match = re.search(r"\((\d+(?:\.\d+)?)%\s*loss\)", output, re.IGNORECASE)

    if loss_match:
        packet_loss = float(loss_match.group(1))
    else:
        # Calculate loss ratio based on transmitted vs received count
        transmitted_match = re.search(r"(\d+)\s+packets?\s+transmitted", output, re.IGNORECASE)
        received_match = re.search(r"(\d+)\s+(?:packets?\s+)?received", output, re.IGNORECASE)
        if transmitted_match and received_match:
            tx = int(transmitted_match.group(1))
            rx = int(received_match.group(1))
            if tx > 0:
                packet_loss = round(float(tx - rx) / tx * 100.0, 2)
            else:
                packet_loss = 100.0
        else:
            packet_loss = 0.0 if ("1 received" in output or "bytes from" in output) else 100.0

    # Parse latency
    latency_ms = None
    avg_match = re.search(r"rtt\s+min/avg/max/[^\s]+\s*=\s*[\d.]+/([\d.]+)/", output, re.IGNORECASE)
    if not avg_match:
        avg_match = re.search(r"Average\s*=\s*(\d+)ms", output, re.IGNORECASE)

    if avg_match:
        latency_ms = float(avg_match.group(1))
    else:
        reply_matches = re.findall(r"time[=<](\d+(?:\.\d+)?)ms", output, re.IGNORECASE)
        if reply_matches:
            times = [float(val) for val in reply_matches]
            latency_ms = round(sum(times) / len(times), 2)
        elif packet_loss < 100.0:
            latency_ms = 5.0  # Default estimate if ping succeeded but format wasn't matched

    # Determine status
    if packet_loss >= 100.0 or latency_ms is None:
        status, latency_ms, packet_loss = "OFFLINE", None, 100.0
    elif packet_loss > 0.0:
        status = "DEGRADED"
    else:
        status = "ONLINE"

    return {"ip": ip_address, "latency_ms": latency_ms, "packet_loss": packet_loss, "status": status}


_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")

# Windows ARP: 192.168.1.10 aa-bb-cc-dd-ee-ff dynamic
_WINDOWS_ARP_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\s+\w+",
    re.MULTILINE
)

# Linux arp -a: ? (192.168.1.10) at aa:bb:cc:dd:ee:ff
_LINUX_ARP_RE = re.compile(
    r"\(\s*(\d{1,3}(?:\.\d{1,3}){3})\s*\)\s+at\s+"
    r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})",
    re.IGNORECASE
)

# Linux ip neigh: 192.168.1.10 dev eth0 lladdr aa:bb:cc:dd:ee:ff
_IP_NEIGH_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+.*?\blladdr\s+"
    r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})",
    re.MULTILINE | re.IGNORECASE
)



def normalize_mac(mac):
    """Normalizes a MAC address string to AA:BB:CC:DD:EE:FF, or returns None if invalid."""
    if not mac:
        return None
    cleaned = mac.strip()
    if not _MAC_RE.match(cleaned):
        return None
    return cleaned.replace("-", ":").upper()



    """Parses Windows (`arp -a`) or Linux (`ip neigh` / `arp -a`) output into (ip_to_mac, mac_to_ip) dictionaries."""
    ip_to_mac = {}
    mac_to_ip = {}
    if not arp_output:
        return ip_to_mac, mac_to_ip

    for ip, raw_mac in _ARP_ROW_RE.findall(arp_output):
        mac = normalize_mac(raw_mac)
        if not mac:
            continue
        if mac == "FF:FF:FF:FF:FF:FF" or mac.startswith("01:00:5E:") or mac.startswith("33:33:"):
            continue
        ip_to_mac[ip] = mac
        mac_to_ip[mac] = ip
    return ip_to_mac, mac_to_ip


def get_arp_mappings():
    """Reads the local OS ARP table safely across Windows and Linux."""
    for cmd in [["arp", "-a"], ["ip", "neigh"]]:
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=5
            )

            if result.returncode == 0 and result.stdout:
                return parse_arp_table(result.stdout)

        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            continue

    return {}, {}


def parse_arp_table(arp_output):
    """Parses Windows and Linux ARP/neighbor table formats."""
    ip_to_mac = {}
    mac_to_ip = {}

    if not arp_output:
        return ip_to_mac, mac_to
        _ip

    matches = []

    matches.extend(_WINDOWS_ARP_RE.findall(arp_output))
    matches.extend(_LINUX_ARP_RE.findall(arp_output))
    matches.extend(_IP_NEIGH_RE.findall(arp_output))

    for ip, raw_mac in matches:
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue

        mac = normalize_mac(raw_mac)

        if not mac:
            continue

        if (
            mac == "FF:FF:FF:FF:FF:FF"
            or mac.startswith("01:00:5E:")
            or mac.startswith("33:33:")
        ):
            continue

        ip_to_mac[ip] = mac
        mac_to_ip[mac] = ip

    return ip_to_mac, mac_to_ip



    # Stimulate ARP/neighbor discovery.
    ping_device(
        str(address),
        count=1,
        timeout_sec=1
    )

    # Check the ARP cache again.
    ip_to_mac, _ = get_arp_mappings()

    mac_address = ip_to_mac.get(str(address))

    return normalize_mac(mac_address) if mac_address else None


def get_mac_for_ip(ip_address):
    """
    Actively attempts to discover the MAC address associated
    with an IPv4 address using the operating system ARP cache.

    A ping attempt is used to stimulate ARP/neighbor discovery.
    The target does not have to reply to ICMP.
    """
    if not ip_address:
        return None

    try:
        address = ipaddress.ip_address(ip_address)

        if not isinstance(address, ipaddress.IPv4Address):
            return None

        if address.is_loopback:
            return None

        # Check ARP cache first.
        ip_to_mac, _ = get_arp_mappings()
        mac_address = ip_to_mac.get(str(address))

        if mac_address:
            return normalize_mac(mac_address)

        # Stimulate ARP cache.
        ping_device(
            str(address),
            count=1,
            timeout_sec=1
        )

        # Check the ARP cache again.
        ip_to_mac, _ = get_arp_mappings()

        mac_address = ip_to_mac.get(str(address))

        return normalize_mac(mac_address) if mac_address else None
    except Exception:
        return None


def resolve_hostname(hostname):
    """Resolves a DNS/mDNS hostname to an IPv4 address, or returns None on failure."""
    if not hostname:
        return None
    try:
        return socket.gethostbyname(hostname.strip())
    except OSError:
        return None


def reverse_dns(ip_address):
    """Performs reverse DNS lookup for an IP address. Returns hostname or None."""
    if not ip_address:
        return None
    try:
        host, _, _ = socket.gethostbyaddr(ip_address)
        return host
    except OSError:
        return None


def get_local_network_info():
    """
    Detects the machine's active local IPv4 address, /24 subnet prefix, and default gateway.
    """
    local_ip = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        local_ip = sock.getsockname()[0]
        sock.close()
    except OSError:
        try:
            local_ip = socket.gethostbyname(socket.gethostname())
        except OSError:
            local_ip = None

    gateway_ip = None
    try:
        # Check Linux route / ip route first
        proc = subprocess.run(
            ["ip", "route"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=3
        )
        if proc.returncode == 0 and proc.stdout:
            m = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", proc.stdout)
            if m:
                gateway_ip = m.group(1)
    except Exception:
        pass

    if not gateway_ip:
        try:
            proc = subprocess.run(
                ["ipconfig"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=3
            )
            # Match Windows Default Gateway IPv4
            gateways = re.findall(r"Default Gateway[^\r\n]*?:\s*(\d{1,3}(?:\.\d{1,3}){3})", proc.stdout)
            if gateways:
                gateway_ip = gateways[0]
        except Exception:
            pass

    subnet_prefix = None
    if local_ip and "." in local_ip:
        parts = local_ip.split(".")
        if len(parts) == 4:
            subnet_prefix = ".".join(parts[:3])

    return {
        "local_ip": local_ip,
        "gateway_ip": gateway_ip,
        "subnet_prefix": subnet_prefix,
        "subnet_cidr": f"{subnet_prefix}.0/24" if subnet_prefix else None
    }


def _tcp_probe(ip, ports=(80, 443, 22, 445, 3389), timeout=0.2):
    """Probes common TCP ports to detect firewalled live hosts."""
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            if result == 0:
                return True
        except Exception:
            pass
    return False


def _udp_broadcast_wake(prefix):
    """Sends lightweight UDP datagrams across subnet to stimulate ARP cache population."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for i in (1, 254, 100, 200):
            sock.sendto(b"DISCOVER", (f"{prefix}.{i}", 9))
        sock.close()
    except Exception:
        pass


def discover_local_network(subnet_cidr=None, max_workers=64):
    """
    Discovers hosts within a supplied IPv4 CIDR subnet.

    If subnet_cidr is omitted, automatically detects the local /24.
    Uses parallel ICMP probing, TCP fallback, ARP mappings and reverse DNS.
    """
    net_info = get_local_network_info()

    # Select manually supplied subnet or automatically detected subnet
    selected_subnet = subnet_cidr or net_info.get("subnet_cidr")

    if not selected_subnet:
        return {
            "network": net_info,
            "hosts": [],
            "error": "No subnet provided and automatic subnet detection failed."
        }

    # Validate subnet
    try:
        network = ipaddress.ip_network(selected_subnet, strict=False)

        if not isinstance(network, ipaddress.IPv4Network):
            raise ValueError("Only IPv4 subnets are supported.")

        if network.num_addresses > 1024:
            raise ValueError(
                "Subnet too large. Maximum supported scan size is 1024 addresses."
            )

    except ValueError as e:
        return {
            "network": net_info,
            "hosts": [],
            "error": str(e)
        }

    subnet_cidr = str(network)
    local_ip = net_info.get("local_ip")
    gateway_ip = net_info.get("gateway_ip")

    # Update network information with the selected subnet
    net_info["subnet_cidr"] = subnet_cidr
    net_info["subnet_prefix"] = ".".join(str(network.network_address).split(".")[:3])
    net_info["manual_scan"] = subnet_cidr

    # Include only local/gateway addresses belonging to the selected subnet
    if local_ip:
        try:
            if ipaddress.ip_address(local_ip) not in network:
                local_ip = None
        except ValueError:
            local_ip = None

    if gateway_ip:
        try:
            if ipaddress.ip_address(gateway_ip) not in network:
                gateway_ip = None
        except ValueError:
            gateway_ip = None

    # Read existing ARP cache
    ip_to_mac, _ = get_arp_mappings()

    # Generate valid target addresses
    target_ips = [str(ip) for ip in network.hosts()]

    ping_results = {}

    def _quick_probe(ip):
        res = ping_device(ip, count=1, timeout_sec=0.5)

        # TCP fallback for devices that block ICMP
        if res["status"] == "OFFLINE" and _tcp_probe(ip):
            res = {
                "ip": ip,
                "latency_ms": None,
                "packet_loss": None,
                "status": "ONLINE (TCP)"
            }

        return ip, res

    # Parallel subnet scanning
    workers = max(1, min(int(max_workers), 64, len(target_ips) or 1))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_quick_probe, ip) for ip in target_ips]

        for fut in as_completed(futures):
            try:
                ip, res = fut.result()

                if res["status"] != "OFFLINE":
                    ping_results[ip] = res

            except Exception:
                continue

    # Refresh ARP table after scanning
    ip_to_mac_fresh, _ = get_arp_mappings()
    ip_to_mac.update(ip_to_mac_fresh)

    # Collect discovered candidates
    candidate_ips = set(ping_results.keys())

    for arp_ip in ip_to_mac:
        try:
            if ipaddress.ip_address(arp_ip) in network:
                candidate_ips.add(arp_ip)
        except ValueError:
            continue

    if gateway_ip:
        candidate_ips.add(gateway_ip)

    if local_ip:
        candidate_ips.add(local_ip)

    # Existing registered devices
    existing_rows = database.fetch_all(
        "SELECT ip_address, mac_address FROM devices"
    )

    existing_ips = {r["ip_address"] for r in existing_rows}

    existing_macs = {
        normalize_mac(r.get("mac_address"))
        for r in existing_rows
        if r.get("mac_address")
    }

    # Resolve hostnames concurrently
    hostnames = {}
    remote_ips = [ip for ip in candidate_ips if ip != local_ip]

    if remote_ips:
        with ThreadPoolExecutor(
            max_workers=min(16, len(remote_ips))
        ) as rpool:

            future_map = {
                rpool.submit(reverse_dns, ip): ip
                for ip in remote_ips
            }

            for fut in as_completed(future_map):
                rip = future_map[fut]

                try:
                    hostnames[rip] = fut.result()
                except Exception:
                    hostnames[rip] = None

    # Build discovery results
    discovered = []

    for ip in sorted(
        candidate_ips,
        key=lambda address: int(ipaddress.ip_address(address))
    ):

        mac = ip_to_mac.get(ip)
        res = ping_results.get(ip)

        is_gateway = ip == gateway_ip
        is_local = ip == local_ip

        hostname = (
            socket.gethostname()
            if is_local
            else hostnames.get(ip)
        )

        if is_gateway:
            suggested_type = "Router"
            suggested_name = hostname or "Network Gateway Router"

        elif is_local:
            suggested_type = "Server"
            suggested_name = hostname or "This Computer"

        else:
            suggested_type = "Workstation"
            suggested_name = hostname or f"Device {ip}"

        discovered.append({
            "ip_address": ip,
            "hostname": hostname,
            "mac_address": mac,
            "latency_ms": res["latency_ms"] if res else None,
            "status": res["status"] if res else "ONLINE (ARP)",
            "is_gateway": is_gateway,
            "is_local_host": is_local,
            "suggested_name": suggested_name,
            "suggested_type": suggested_type,
            "already_registered": (
                ip in existing_ips
                or (
                    mac is not None
                    and normalize_mac(mac) in existing_macs
                )
            )
        })

    return {
        "network": net_info,
        "hosts": discovered
    }

def _update_device_ip(dev_id, device_name, old_ip, new_ip, source_label):
    """Updates a device's IP address in DB if unique and logs an informational IP_CHANGED event."""
    if not new_ip or new_ip == old_ip:
        return False

    conflict = database.fetch_one(
        "SELECT id FROM devices WHERE ip_address = %s AND id != %s",
        (new_ip, dev_id)
    )
    if conflict:
        print(f"[Monitor] Cannot reassign '{device_name}' to {new_ip}: IP already assigned to device #{conflict['id']}.")
        return False

    database.execute_query(
        "UPDATE devices SET ip_address = %s WHERE id = %s",
        (new_ip, dev_id)
    )
    detector.record_alert(
        device_id=dev_id,
        alert_type="IP_CHANGED",
        severity="INFO",
        message=f"Dynamic IP update for '{device_name}' via {source_label}: {old_ip} -> {new_ip}."
    )
    return True


def probe_and_record(device):
    """
    Pings a single device, resolves dynamic DHCP IP changes via hostname or MAC (ARP),
    records time-series metrics, updates device status, and analyzes for anomalies.
    """
    ip = device['ip_address']
    dev_id = device['id']
    name = device['name']
    dev_type = device.get('device_type', 'Workstation')
    hostname = (device.get('hostname') or "").strip() or None
    mac = normalize_mac(device.get('mac_address'))

    # 0. Pre-probe dynamic DNS/mDNS hostname resolution
    if hostname:
        resolved_ip = resolve_hostname(hostname)
        if resolved_ip and resolved_ip != ip:
            if _update_device_ip(dev_id, name, ip, resolved_ip, f"hostname '{hostname}'"):
                ip = resolved_ip

    result = ping_device(ip, device_type=dev_type)

    # Auto-recover dynamic DHCP IP via MAC address if host appears offline
    if result['status'] == 'OFFLINE' and mac:
        _, mac_to_ip = get_arp_mappings()
        candidate_ip = mac_to_ip.get(mac)
        if candidate_ip and candidate_ip != ip:
            retry_res = ping_device(candidate_ip, device_type=dev_type)
            if retry_res['status'] != 'OFFLINE':
                if _update_device_ip(dev_id, name, ip, candidate_ip, f"MAC {mac}"):
                    ip = candidate_ip
                    result = retry_res

    # Auto-learn MAC address from ARP table for reachable LAN hosts if not yet recorded
    if result['status'] != 'OFFLINE' and not mac and not ip.startswith("127.") and ip != "localhost":
        ip_to_mac, _ = get_arp_mappings()
        learned_mac = ip_to_mac.get(ip)
        if learned_mac:
            database.execute_query(
                "UPDATE devices SET mac_address = %s WHERE id = %s",
                (learned_mac, dev_id)
            )
            mac = learned_mac



    # 1. Insert time-series metric record
    insert_metric_sql = """
        INSERT INTO metrics (device_id, latency_ms, packet_loss, status)
        VALUES (%s, %s, %s, %s)
    """
    database.execute_query(
        insert_metric_sql,
        (dev_id, result['latency_ms'], result['packet_loss'], result['status'])
    )

    # 2. Update device status and last_checked timestamp
    engine = database.get_active_engine()
    if engine == 'mysql':
        update_device_sql = """
            UPDATE devices
            SET status = %s, last_checked = CURRENT_TIMESTAMP
            WHERE id = %s
        """
    else:
        update_device_sql = """
            UPDATE devices
            SET status = %s, last_checked = datetime('now')
            WHERE id = %s
        """
    database.execute_query(update_device_sql, (result['status'], dev_id))

    # 3. Analyze for anomalies
    triggered = detector.analyze_metric(
        device_id=dev_id,
        device_name=name,
        ip_address=ip,
        latency_ms=result['latency_ms'],
        packet_loss=result['packet_loss'],
        status=result['status']
    )

    result['ip'] = ip
    result['mac_address'] = mac
    result['device_name'] = name
    result['device_id'] = dev_id
    result['triggered_alerts'] = triggered
    return result


def run_monitoring_cycle():
    """Fetches all registered devices and runs a probe on each one."""
    devices = database.fetch_all(
        "SELECT id, name, ip_address, hostname, mac_address, device_type FROM devices"
    )
    if not devices:
        print("[Monitor] No devices found in inventory to monitor.")
        return []

    print(f"\n[Monitor] --- Probing {len(devices)} network devices ---")
    results = []
    for dev in devices:
        res = probe_and_record(dev)
        lat_str = f"{res['latency_ms']:.1f}ms" if res['latency_ms'] is not None else "N/A"
        print(f" - {dev['name']} ({res['ip']}): Status={res['status']}, Latency={lat_str}, Loss={res['packet_loss']}%")
        results.append(res)
    return results


# Background thread worker flag
_monitor_thread = None
_stop_event = threading.Event()


def _monitoring_worker(interval_seconds):
    """Continuous worker function executed inside a daemon thread."""
    print(f"[Monitor] Background monitoring worker started (Cycle interval: {interval_seconds}s).")
    while not _stop_event.is_set():
        try:
            run_monitoring_cycle()
        except Exception as e:
            print(f"[Monitor] Error during monitoring cycle: {e}")
        # Sleep with periodic check for stop event
        _stop_event.wait(interval_seconds)


def start_background_monitor(interval_seconds=None):
    """Starts the network monitor in a background daemon thread."""
    global _monitor_thread
    if interval_seconds is None:
        interval_seconds = config.MONITOR_INTERVAL_SECONDS

    if _monitor_thread is None or not _monitor_thread.is_alive():
        _stop_event.clear()
        _monitor_thread = threading.Thread(
            target=_monitoring_worker,
            args=(interval_seconds,),
            daemon=True
        )
        _monitor_thread.start()
        print("[Monitor] Background monitoring thread initiated.")


def stop_background_monitor():
    """Stops the background monitoring worker."""
    global _stop_event
    _stop_event.set()
    print("[Monitor] Background monitoring stopping...")


if __name__ == "__main__":
    database.init_db()
    print("Testing single network monitoring probe cycle:")
    run_monitoring_cycle()
