"""
Main Flask Web Application.
Serves the web dashboard and REST API for real-time network monitoring,
anomaly detection visualization, and device management.
"""

import os
import io
import re
import csv
import atexit
import ipaddress
from flask import Flask, render_template, request, jsonify, Response
import config
import database
from modules import monitor

app = Flask(__name__)
app.config['SECRET_KEY'] = config.SECRET_KEY

# Ensure database is initialized
database.init_db()

# Initial startup ping for all registered devices
def _startup_ping_all():
    try:
        devices = database.fetch_all("SELECT * FROM devices")
        for dev in devices:
            monitor.probe_and_record(dev)
    except Exception:
        pass

_startup_ping_all()

# Start background monitor worker (can be disabled via env var during unit tests)
if os.environ.get("DISABLE_BACKGROUND_MONITOR") != "1":
    monitor.start_background_monitor(config.MONITOR_INTERVAL_SECONDS)
    atexit.register(monitor.stop_background_monitor)


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def _is_ip_literal(host):
    """Returns True if host is a literal IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_valid_host(host):
    """Validates an IPv4/IPv6 address or RFC-compliant hostname."""
    if not host or any(ch.isspace() for ch in host):
        return False
    if _is_ip_literal(host):
        return True
    return bool(_HOSTNAME_RE.match(host))


@app.context_processor
def inject_globals():
    """Injects global template variables available across all pages."""
    return {"db_engine": database.get_active_engine().upper()}


# -------------------------------------------------------------------
# Web Page Routes (HTML Templates)
# -------------------------------------------------------------------

@app.route("/")
def index():
    """System status page."""
    return render_template("index.html")


@app.route("/devices")
def devices_page():
    """Device Inventory Management page."""
    devices = database.fetch_all("SELECT * FROM devices ORDER BY id ASC")
    return render_template("devices.html", devices=devices)


def _query_alerts(severity="ALL", status="all", limit=100):
    """Fetches filtered alerts joined with device details."""
    conditions = []
    params = []

    severity = (severity or "ALL").upper()
    if severity in ("CRITICAL", "WARNING", "INFO"):
        conditions.append("a.severity = %s")
        params.append(severity)

    status = (status or "all").lower()
    if status == "active":
        conditions.append("a.is_resolved = 0")
    elif status == "resolved":
        conditions.append("a.is_resolved = 1")

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    sql = f"""
        SELECT a.*, d.name AS device_name, d.ip_address, d.device_type
        FROM alerts a
        JOIN devices d ON a.device_id = d.id
        {where_clause}
        ORDER BY a.created_at DESC, a.id DESC LIMIT %s
    """
    params.append(limit)
    return database.fetch_all(sql, tuple(params))


@app.route("/alerts")
def alerts_page():
    """Anomaly Incident Log and History page."""
    severity = request.args.get("severity", "ALL").upper()
    status = request.args.get("status", "all").lower()
    alerts = _query_alerts(severity=severity, status=status, limit=100)
    return render_template(
        "alerts.html",
        alerts=alerts,
        selected_severity=severity,
        selected_status=status
    )


@app.route("/api/metrics/recent", methods=["GET"])
def api_recent_metrics():
    """
    Returns time-series latency metrics for Chart.js.
    Provides up to the last 15 readings per device.
    """
    devices = database.fetch_all("SELECT id, name FROM devices ORDER BY id ASC")
    chart_data = {
        "labels": [],
        "datasets": []
    }

    colors = [
        {"border": "#0d6efd", "bg": "rgba(13, 110, 253, 0.1)"},
        {"border": "#198754", "bg": "rgba(25, 135, 84, 0.1)"},
        {"border": "#fd7e14", "bg": "rgba(253, 126, 20, 0.1)"},
        {"border": "#6f42c1", "bg": "rgba(111, 66, 193, 0.1)"},
        {"border": "#0dcaf0", "bg": "rgba(13, 202, 240, 0.1)"},
        {"border": "#d63384", "bg": "rgba(214, 51, 132, 0.1)"}
    ]

    device_series = []
    max_points = 0
    longest_timestamps = []

    for dev in devices:
        metrics = database.fetch_all("""
            SELECT latency_ms, timestamp FROM metrics
            WHERE device_id = %s
            ORDER BY id DESC LIMIT 15
        """, (dev['id'],))
        metrics.reverse()
        device_series.append((dev, metrics))
        if len(metrics) > max_points:
            max_points = len(metrics)
            longest_timestamps = [str(m['timestamp'])[-8:] for m in metrics]

    chart_data["labels"] = longest_timestamps

    for idx, (dev, metrics) in enumerate(device_series):
        points = [m['latency_ms'] if m['latency_ms'] is not None else 0 for m in metrics]
        if len(points) < max_points:
            points = [None] * (max_points - len(points)) + points

        color = colors[idx % len(colors)]
        chart_data["datasets"].append({
            "label": dev['name'],
            "data": points,
            "borderColor": color["border"],
            "backgroundColor": color["bg"],
            "tension": 0.3,
            "fill": True,
            "spanGaps": True
        })

    return jsonify(chart_data)


@app.route("/api/devices", methods=["GET", "POST"])
def api_devices():
    """List all devices or register a new institutional device with real live verification."""
    if request.method == "POST":
        data = request.get_json() or request.form
        name = data.get("name", "").strip()
        target = data.get("ip_address", "").strip()
        hostname = (data.get("hostname") or "").strip() or None
        if hostname == "":
            hostname = None
        raw_mac = (data.get("mac_address") or "").strip()
        dev_type = data.get("device_type", "Workstation").strip()
        location = data.get("location", "Institutional Lab").strip()
        require_reachable = bool(data.get("require_reachable", False))

        if not name or not target:
            return jsonify({"status": "error", "message": "Name and IP address (or hostname) are required."}), 400

        if not _is_valid_host(target):
            return jsonify({"status": "error", "message": "Please enter a valid IP address or hostname."}), 400

        if hostname and not _is_valid_host(hostname):
            return jsonify({"status": "error", "message": "Please enter a valid hostname."}), 400

        mac_address = None
        if raw_mac:
            mac_address = monitor.normalize_mac(raw_mac)
            if not mac_address:
                return jsonify({"status": "error", "message": "Invalid MAC address format (use AA:BB:CC:DD:EE:FF)."}), 400

        # If user entered a hostname into the primary target field, resolve it to a real IP
        ip = target
        if not _is_ip_literal(target):
            if not hostname:
                hostname = target
            resolved_ip = monitor.resolve_hostname(target)
            if resolved_ip:
                ip = resolved_ip
            elif require_reachable:
                return jsonify({
                    "status": "error",
                    "message": f"Could not resolve hostname '{target}' on the network."
                }), 422

        # Check for duplicate IP
        existing = database.fetch_one("SELECT id FROM devices WHERE ip_address = %s", (ip,))
        if existing:
            return jsonify({"status": "error", "message": f"Device with IP {ip} already exists."}), 409

        # Execute real live probe to verify reachability and discover real metadata
        probe = monitor.ping_device(ip, count=2, timeout_sec=1, device_type=dev_type)
        if require_reachable and probe["status"] == "OFFLINE":
            return jsonify({
                "status": "error",
                "message": (
                    f"Host '{ip}' did not respond to ICMP ping (100% packet loss). "
                    "Verify the device is online or uncheck 'Verify host is reachable'."
                )
            }), 422

        if not hostname and _is_ip_literal(ip):
            hostname = monitor.reverse_dns(ip)

        if not mac_address and probe["status"] != "OFFLINE" and not ip.startswith("127.") and ip != "localhost":
            ip_to_mac, _ = monitor.get_arp_mappings()
            mac_address = ip_to_mac.get(ip)

        engine = database.get_active_engine()
        last_checked_expr = "CURRENT_TIMESTAMP" if engine == "mysql" else "datetime('now')"
        sql = f"""
            INSERT INTO devices (name, ip_address, hostname, mac_address, device_type, location, status, last_checked)
            VALUES (%s, %s, %s, %s, %s, %s, %s, {last_checked_expr})
        """
        new_id = database.insert_and_get_id(
            sql,
            (name, ip, hostname, mac_address, dev_type, location, probe["status"])
        )
        database.execute_query(
            "INSERT INTO metrics (device_id, latency_ms, packet_loss, status) VALUES (%s, %s, %s, %s)",
            (new_id, probe["latency_ms"], probe["packet_loss"], probe["status"])
        )

        return jsonify({
            "status": "success",
            "device_id": new_id,
            "ip_address": ip,
            "hostname": hostname,
            "mac_address": mac_address,
            "probe_status": probe["status"],
            "latency_ms": probe["latency_ms"],
            "message": f"Device registered ({probe['status']})."
        }), 201

    devices = database.fetch_all("SELECT * FROM devices ORDER BY id ASC")
    return jsonify(devices)

@app.route("/api/devices/discover", methods=["POST"])
def api_discover_devices():
    """
    Discovers devices using either a manually supplied CIDR
    or the automatically detected local subnet.
    """
    data = request.get_json(silent=True) or {}

    subnet_cidr = (data.get("subnet") or "").strip()

    if subnet_cidr:
        try:
            network = ipaddress.ip_network(subnet_cidr, strict=False)

            if not isinstance(network, ipaddress.IPv4Network):
                raise ValueError("Only IPv4 subnets are supported.")

            if network.num_addresses > 1024:
                raise ValueError(
                    "Subnet too large. Maximum supported scan size is 1024 addresses."
                )

            subnet_cidr = str(network)

        except ValueError as e:
            return jsonify({
                "status": "error",
                "message": str(e)
            }), 400

    discovery = monitor.discover_local_network(
        subnet_cidr=subnet_cidr or None
    )

    if discovery.get("error"):
        return jsonify({
            "status": "error",
            "message": discovery["error"]
        }), 400

    return jsonify({
        "status": "success",
        **discovery
    })

@app.route("/api/devices/<int:device_id>", methods=["DELETE", "PUT"])
def api_device_action(device_id):
    """Handles updating or deleting a specific device."""
    if request.method == "DELETE":
        database.execute_query("DELETE FROM devices WHERE id = %s", (device_id,))
        return jsonify({"status": "success", "message": f"Device #{device_id} deleted."})
    else:
        data = request.get_json() or request.form
        name = data.get("name", "").strip()
        if not name:
            return jsonify({"status": "error", "message": "Device name is required."}), 400
        database.execute_query("UPDATE devices SET name = %s WHERE id = %s", (name, device_id))
        return jsonify({"status": "success", "message": "Device updated successfully."})


@app.route("/api/devices/<int:device_id>/ping", methods=["POST"])
@app.route("/api/devices/<int:device_id>/ping", methods=["POST"])
def api_ping_device(device_id):
    """Triggers an immediate on-demand probe for a single device."""
    dev = database.fetch_one("SELECT * FROM devices WHERE id = %s", (device_id,))
    if not dev:
        return jsonify({"status": "error", "message": "Device not found."}), 404

    result = monitor.probe_and_record(dev)
    return jsonify({"status": "success", "result": result})


@app.route("/api/alerts/active", methods=["GET"])
@app.route("/api/alerts/active", methods=["GET"])
def api_active_alerts():
    """Returns active unresolved alerts for live dashboard updates."""
    alerts = _query_alerts(status="active", limit=10)
    for alert in alerts:
        if alert.get("created_at") is not None:
            alert["created_at"] = str(alert["created_at"])
    return jsonify(alerts)


@app.route("/api/alerts/clear", methods=["POST"])
def api_clear_alerts():
    """Clears all anomaly alerts from the logs and resets auto-increment ID."""
    database.execute_query("DELETE FROM alerts")
    engine = database.get_active_engine()
    if engine == 'sqlite':
        database.execute_query("DELETE FROM sqlite_sequence WHERE name='alerts'")
    else:
        database.execute_query("ALTER TABLE alerts AUTO_INCREMENT = 1")
    return jsonify({"status": "success", "message": "All alert logs cleared and ID reset."})


@app.route("/api/alerts/export", methods=["GET"])
def api_export_alerts():
    """Exports filtered anomaly alerts as a downloadable CSV report."""
    severity = request.args.get("severity", "ALL").upper()
    status = request.args.get("status", "all").lower()
    alerts = _query_alerts(severity=severity, status=status, limit=1000)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Alert ID", "Severity", "Device Name", "IP Address", "Device Type",
        "Alert Type", "Message", "Recorded Value", "Threshold Value",
        "Status", "Created At"
    ])
    for a in alerts:
        writer.writerow([
            a["id"],
            a["severity"],
            a["device_name"],
            a["ip_address"],
            a["device_type"],
            a["alert_type"],
            a["message"],
            a["metric_value"] if a["metric_value"] is not None else "",
            a["threshold_value"] if a["threshold_value"] is not None else "",
            "Resolved" if a["is_resolved"] else "Active",
            str(a["created_at"])
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=anomaly_alerts_report.csv"}
    )


@app.route("/api/alerts/<int:alert_id>/resolve", methods=["POST"])
def api_resolve_alert(alert_id):
    """Marks an active anomaly alert as resolved by the network administrator."""
    database.execute_query("UPDATE alerts SET is_resolved = 1 WHERE id = %s", (alert_id,))
    return jsonify({"status": "success", "message": f"Alert #{alert_id} resolved."})


@app.route("/ping-stream", methods=["GET"])
def ping_stream():
    ip = request.args.get("ip", "").strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return jsonify({"status": "error", "message": "Invalid IP address."}), 400

    def generate():
        cmd = ["stdbuf", "-oL", "ping", "-c", "5", ip] if os.name != 'nt' else ["ping", "-n", "5", ip]
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1
        )
        try:
            for line in iter(process.stdout.readline, ''):
                yield f"data: {line}\n\n"
            process.stdout.close()
            process.wait()
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait()

    return Response(generate(), mimetype="text/event-stream", headers={"X-Accel-Buffering": "no", "Cache-Control": "no-cache"})
@app.route("/api/device/<int:device_id>/metrics", methods=["GET"])
def api_device_metrics(device_id):
    """Returns historical latency, packet loss, and specific device interface status."""
    dev = database.fetch_one("SELECT * FROM devices WHERE id = %s", (device_id,))
    metrics = database.fetch_all("""
        SELECT latency_ms, packet_loss, status, timestamp
        FROM metrics
        WHERE device_id = %s
        ORDER BY timestamp DESC LIMIT 50
    """, (device_id,))

    for m in metrics:
        if m.get("timestamp"):
            m["timestamp"] = str(m["timestamp"])

    interfaces = monitor.get_device_interface_status(dev) if dev else {}
    return jsonify({"metrics": metrics, "interfaces": interfaces})





if __name__ == "__main__":
    print(f"\n==================================================================")
    print(f" Intelligent Network Performance Monitoring & Anomaly Detection")
    print(f" Starting Web Dashboard at: http://{config.FLASK_HOST}:{config.FLASK_PORT}")
    print(f" Database Mode: {database.get_active_engine().upper()}")
    print(f"==================================================================\n")
    app.run(
        host=config.FLASK_HOST,
        port=config.FLASK_PORT,
        debug=config.DEBUG,
        use_reloader=False
    )
