"""
Minimal standalone HTTP Server & Web Application for Network Monitor.
Replaces Flask with standard library http.server to run without external dependencies (Flask).
"""

import os
import json
import sqlite3
import urllib.parse
from http.server import HTTPServer, BaseHTTPRequestHandler
import config
import database
from modules import monitor

database.init_db()

class NetPulseHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed_path = urllib.parse.urlparse(self.path)
        path = parsed_path.path
        query = urllib.parse.parse_qs(parsed_path.query)

        if path.startswith("/ping-stream"):
            ip = query.get("ip", [""])[0].strip()
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                self.send_json({"status": "error", "message": "Invalid IP address."}, 400)
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            cmd = ["stdbuf", "-oL", "ping", "-c", "5", ip] if os.name != 'nt' else ["ping", "-n", "5", ip]
            try:
                process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1
                )
                for line in process.stdout:
                    try:
                        self.wfile.write(f"data: {line}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    except Exception:
                        break
                process.wait()
            except Exception:
                pass
            return

        if path == "/" or path == "/devices":
            self.serve_html("devices.html")
        elif path == "/alerts":
            self.serve_html("alerts.html")
        elif path.startswith("/api/device/") and path.endswith("/metrics"):
            parts = path.split("/")
            try:
                device_id = int(parts[3])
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
                self.send_json({"metrics": metrics, "interfaces": interfaces})
            except Exception as e:
                self.send_json({"status": "error", "message": str(e)}, 400)
        elif path == "/api/interfaces":
            self.send_json(monitor.get_interface_status())
        elif path == "/api/alerts/active":
            alerts = database.fetch_all("""
                SELECT a.*, d.name AS device_name, d.ip_address, d.device_type
                FROM alerts a JOIN devices d ON a.device_id = d.id
                WHERE a.is_resolved = 0 ORDER BY a.created_at DESC LIMIT 10
            """)
            for a in alerts:
                if a.get("created_at"):
                    a["created_at"] = str(a["created_at"])
            self.send_json(alerts)
        elif path.startswith("/static/") or path.endswith(".css") or path.endswith(".js"):
            self.serve_static(path)
        else:
            # Default fetch devices or html
            devices = database.fetch_all("SELECT * FROM devices ORDER BY id ASC")
            self.send_json(devices)

    def do_POST(self):
        parsed_path = urllib.parse.urlparse(self.path)
        path = parsed_path.path
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length).decode('utf-8') if content_length > 0 else ""
        data = {}
        if body:
            try:
                data = json.loads(body)
            except Exception:
                data = urllib.parse.parse_qs(body)
                data = {k: v[0] for k, v in data.items()}

        if path == "/api/devices":
            name = data.get("name", "").strip()
            ip = data.get("ip_address", "").strip()
            dev_type = data.get("device_type", "Workstation").strip()
            location = data.get("location", "Institutional Lab").strip()
            if not name or not ip:
                self.send_json({"status": "error", "message": "Name and IP address are required."}, 400)
                return
            probe = monitor.ping_device(ip, count=2, timeout_sec=1, device_type=dev_type)
            new_id = database.insert_and_get_id(
                "INSERT INTO devices (name, ip_address, device_type, location, status) VALUES (%s, %s, %s, %s, %s)",
                (name, ip, dev_type, location, probe["status"])
            )
            database.execute_query(
                "INSERT INTO metrics (device_id, latency_ms, packet_loss, status) VALUES (%s, %s, %s, %s)",
                (new_id, probe["latency_ms"], probe["packet_loss"], probe["status"])
            )
            self.send_json({"status": "success", "device_id": new_id}, 201)
        elif path == "/api/devices/discover":
            discovery = monitor.discover_local_network()
            self.send_json({"status": "success", **discovery})
        elif path.startswith("/api/devices/") and path.endswith("/ping"):
            parts = path.split("/")
            try:
                device_id = int(parts[3])
                dev = database.fetch_one("SELECT * FROM devices WHERE id = %s", (device_id,))
                if not dev:
                    self.send_json({"status": "error", "message": "Device not found."}, 404)
                    return
                result = monitor.probe_and_record(dev)
                self.send_json({"status": "success", "result": result})
            except Exception as e:
                self.send_json({"status": "error", "message": str(e)}, 500)
        elif path == "/api/alerts/clear":
            database.execute_query("DELETE FROM alerts")
            try:
                if database.get_active_engine() == 'sqlite':
                    database.execute_query("DELETE FROM sqlite_sequence WHERE name='alerts'")
                else:
                    database.execute_query("ALTER TABLE alerts AUTO_INCREMENT = 1")
            except Exception:
                pass
            self.send_json({"status": "success", "message": "All alerts cleared."})
        elif path == "/api/alerts/export":
            severity = query.get("severity", ["ALL"])[0].upper()
            status = query.get("status", ["all"])[0].lower()
            alerts = database.fetch_all("SELECT a.*, d.name AS device_name, d.ip_address, d.device_type FROM alerts a JOIN devices d ON a.device_id = d.id ORDER BY a.created_at DESC LIMIT 1000")
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["ID", "Severity", "Device", "IP", "Type", "Message", "Time", "Resolved"])
            for a in alerts:
                writer.writerow([a['id'], a['severity'], a['device_name'], a['ip_address'], a['alert_type'], a['message'], a['created_at'], a['is_resolved']])
            csv_data = output.getvalue()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Disposition", "attachment; filename=alerts_export.csv")
            self.end_headers()
            self.wfile.write(csv_data.encode("utf-8"))
        elif path.startswith("/api/alerts/") and path.endswith("/resolve"):
            parts = path.split("/")
            try:
                alert_id = int(parts[3])
                database.execute_query("UPDATE alerts SET is_resolved = 1 WHERE id = %s", (alert_id,))
                self.send_json({"status": "success", "message": "Alert resolved."})
            except Exception as e:
                self.send_json({"status": "error", "message": str(e)}, 500)
        else:
            self.send_json({"status": "error", "message": "Not found"}, 404)

    def do_PUT(self):
        parsed_path = urllib.parse.urlparse(self.path)
        path = parsed_path.path
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length).decode('utf-8') if content_length > 0 else ""
        data = {}
        if body:
            try:
                data = json.loads(body)
            except Exception:
                pass
        if path.startswith("/api/devices/"):
            parts = path.split("/")
            try:
                device_id = int(parts[3])
                name = data.get("name", "").strip()
                if not name:
                    self.send_json({"status": "error", "message": "Name is required."}, 400)
                    return
                database.execute_query("UPDATE devices SET name = %s WHERE id = %s", (name, device_id))
                self.send_json({"status": "success", "message": "Device updated."})
            except Exception as e:
                self.send_json({"status": "error", "message": str(e)}, 500)
        else:
            self.send_json({"status": "error", "message": "Not found"}, 404)

    def do_DELETE(self):
        parsed_path = urllib.parse.urlparse(self.path)
        path = parsed_path.path
        if path.startswith("/api/devices/"):
            parts = path.split("/")
            try:
                device_id = int(parts[3])
                database.execute_query("DELETE FROM devices WHERE id = %s", (device_id,))
                self.send_json({"status": "success", "message": "Device deleted."})
            except Exception as e:
                self.send_json({"status": "error", "message": str(e)}, 500)
        else:
            self.send_json({"status": "error", "message": "Not found"}, 404)

    def serve_html(self, template_name):
        template_path = os.path.join("templates", template_name)
        if not os.path.exists(template_path):
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Template not found")
            return

        with open(template_path, "r", encoding="utf-8") as f:
            content = f.read()

        # Simple Jinja template replacements for standalone server
        devices = database.fetch_all("SELECT * FROM devices ORDER BY id ASC")
        db_engine = database.get_active_engine().upper()

        # Replace basic blocks / variables
        content = content.replace("{{ db_engine }}", db_engine)
        content = content.replace("{% extends \"base.html\" %}", "")
        content = content.replace("{% block title %}", "").replace("{% endblock %}", "")
        content = content.replace("{% block content %}", "").replace("{% block scripts %}", "")

        # Render simple loops for devices table if present in devices.html
        if "devices.html" in template_name:
            rows_html = ""
            if devices:
                for d in devices:
                    last_check = str(d['last_checked']) if d['last_checked'] else 'Never'
                    status = d['status'] or 'UNKNOWN'
                    badge_class = "bg-success-subtle text-success border border-success" if status == 'ONLINE' else ("bg-warning-subtle text-warning border border-warning" if status == 'DEGRADED' else "bg-danger-subtle text-danger border border-danger")
                    rows_html += f"""
                            <tr id="device-row-{d['id']}">
                                <td class="text-muted fw-bold">#{d['id']}</td>
                                <td class="fw-semibold text-dark">
                                    <span id="dev-name-text-{d['id']}" class="text-primary text-decoration-none" style="cursor: pointer;" onclick="showStats({d['id']}, '{d['name']}')" title="Click to view statistics">
                                        {d['name']}
                                    </span>
                                    <button class="btn btn-sm btn-link text-muted p-0 ms-2" onclick="renameDevice({d['id']}, '{d['name']}')" title="Rename Device">
                                        <i class="bi bi-pencil-square"></i>
                                    </button>
                                </td>
                                <td>
                                    <code id="dev-ip-{d['id']}">{d['ip_address']}</code>
                                </td>
                                <td>
                                    <span class="badge bg-light text-dark border">
                                        <i class="bi bi-cpu me-1"></i>{d['device_type']}
                                    </span>
                                </td>
                                <td class="text-secondary small">{d['location']}</td>
                                <td>
                                    <span class="badge {badge_class}" id="dev-status-{d['id']}">{status}</span>
                                </td>
                                <td class="small text-muted" id="dev-last-{d['id']}">
                                    {last_check}
                                </td>
                                <td class="text-end pe-4">
                                    <button class="btn btn-sm btn-outline-info me-1" onclick="showStats({d['id']}, '{d['name']}')" title="View Statistics">
                                        <i class="bi bi-graph-up"></i> Stats
                                    </button>
                                    <button class="btn btn-sm btn-outline-primary me-1" onclick="pingDevice({d['id']})" title="Execute Ping Diagnostic">
                                        <i class="bi bi-activity"></i> Ping
                                    </button>
                                    <button class="btn btn-sm btn-outline-danger" data-device-id="{d['id']}" data-device-name="{d['name']}" onclick="deleteDevice(this)" title="Remove Device">
                                        <i class="bi bi-trash"></i>
                                    </button>
                                </td>
                            </tr>
                    """
            # Replace placeholder or table body
            content = content.replace("{% if devices %}", "").replace("{% endif %}", "").replace("{% for d in devices %}", "").replace("{% endfor %}", "")
            # Inject rows into table tbody
            if "<tbody id=\"devices-tbody\">" in content:
                parts = content.split("<tbody id=\"devices-tbody\">")
                content = parts[0] + "<tbody id=\"devices-tbody\">" + rows_html + parts[1].split("</tbody>")[1]

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(content.encode("utf-8"))

    def serve_static(self, path):
        static_path = path.lstrip("/")
        if os.path.exists(static_path):
            with open(static_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            if path.endswith(".css"):
                self.send_header("Content-Type", "text/css")
            elif path.endswith(".js"):
                self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(content)
        else:
            self.send_response(404)
            self.end_headers()

    def send_json(self, data, status=200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    server = HTTPServer(("0.0.0.0", port), NetPulseHandler)
    print(f"[Server] NetPulse running on http://0.0.0.0:{port} (Standard Library Standalone Server)")
    server.serve_forever()
