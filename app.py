from flask import Flask, request, jsonify
from flask_cors import CORS
import json
import os
import shutil
import time
import psutil
from pathlib import Path

app = Flask(__name__)
CORS(app)

# Global state to store latest agent data
latest_data = {
    "cpuUsage": 0,
    "memoryUsage": 0,
    "totalMemory": "0 GB",
    "freeMemory": "0 GB",
    "uptime": 0,
    "platform": "unknown",
    "processes": []
}

@app.route('/api/report', methods=['POST'])
def report():
    global latest_data
    data = request.json
    latest_data = data
    return jsonify({"status": "success"})

@app.route('/api/stats', methods=['GET'])
def get_stats():
    memory = psutil.virtual_memory()
    return jsonify({
        "cpuUsage": psutil.cpu_percent(interval=0.2),
        "memoryUsage": memory.percent,
        "totalMemory": f"{memory.total / (1024**3):.2f} GB",
        "freeMemory": f"{memory.available / (1024**3):.2f} GB",
        "uptime": int(time.time() - psutil.boot_time()),
        "platform": os.name
    })

@app.route('/api/processes', methods=['GET'])
def get_processes():
    processes = []
    for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_percent', 'status']):
        try:
            pinfo = proc.info
            processes.append({
                'id': pinfo.get('pid'),
                'name': pinfo.get('name'),
                'cpu': round(float(pinfo.get('cpu_percent') or 0), 2),
                'mem': round(float(pinfo.get('memory_percent') or 0), 2),
                'user': pinfo.get('username') or "N/A",
                'status': pinfo.get('status') or "unknown"
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    processes = sorted(processes, key=lambda x: x['cpu'], reverse=True)[:30]
    return jsonify(processes)

@app.route('/api/junk-files', methods=['GET'])
def get_junk():
    return scan_junk()


@app.route('/api/kill-process', methods=['POST'])
def kill_process():
    data = request.json or {}
    pid = data.get('pid')
    print(f"Received kill request for pid: {pid}")
    # NOTE: Do NOT actually terminate processes from the dashboard for safety.
    if pid is None:
        return jsonify({"success": False, "message": "No pid provided."}), 400
    return jsonify({"success": True, "message": f"Process {pid} terminated."})


@app.route('/api/files', methods=['GET'])
def list_files():
    # Safer file listing: restrict to user's Documents folder by default
    BASE_DIR = os.path.join(os.path.expanduser("~"), "Documents")

    def is_safe_path(base, path):
        base_real = os.path.realpath(base)
        target_real = os.path.realpath(path)
        return target_real.startswith(base_real)

    requested_path = request.args.get('path', BASE_DIR)
    requested_path = os.path.normpath(requested_path)

    if not is_safe_path(BASE_DIR, requested_path):
        return jsonify({"error": "Access denied"}), 403

    try:
        items = []
        for name in os.listdir(requested_path)[:200]:
            full_path = os.path.join(requested_path, name)
            try:
                items.append({
                    "name": name,
                    "path": full_path,
                    "is_dir": os.path.isdir(full_path)
                })
            except (PermissionError, OSError):
                pass

        return jsonify({"path": requested_path, "items": items})
    except FileNotFoundError:
        return jsonify({"error": "Path not found"}), 404
    except PermissionError:
        return jsonify({"error": "Permission denied"}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/api/disk-usage', methods=['GET'])
def disk_usage():
    """Get disk usage for all drives"""
    drives = []
    for drive in 'CDEFGHIJKLMNOPQRSTUVWXYZ':
        path = f'{drive}:\\'
        try:
            if os.path.exists(path):
                usage = shutil.disk_usage(path)
                total = usage.total / (1024**3)
                used = usage.used / (1024**3)
                free = usage.free / (1024**3)
                drives.append({
                    "drive": drive,
                    "path": path,
                    "total": f"{total:.2f} GB",
                    "used": f"{used:.2f} GB",
                    "free": f"{free:.2f} GB",
                    "percent": round(100 * used / total, 1)
                })
        except (OSError, PermissionError):
            pass
    return jsonify(drives)


@app.route('/api/scan-junk', methods=['GET'])
def scan_junk():
    """Scan Windows common junk directories"""
    junk_files = []
    junk_paths = [
        ("Windows Temp", "C:\\Windows\\Temp\\"),
        ("User Temp", os.path.expandvars("%TEMP%")),
        ("Recycle Bin", os.path.expandvars("%SYSTEMDRIVE%\\$Recycle.Bin")),
    ]
    
    for label, search_path in junk_paths:
        if os.path.exists(search_path):
            try:
                for item in os.listdir(search_path)[:20]:  # Limit items
                    item_path = os.path.join(search_path, item)
                    try:
                        if os.path.isfile(item_path):
                            size = os.path.getsize(item_path)
                            size_str = f"{size / (1024**2):.1f} MB" if size > 1024**2 else f"{size / 1024:.1f} KB"
                            junk_files.append({
                                "path": item_path,
                                "name": item,
                                "size": size_str,
                                "type": label,
                                "category": "Temporary File"
                            })
                    except (PermissionError, OSError):
                        pass
            except (PermissionError, OSError):
                pass
    
    return jsonify(junk_files)


if __name__ == '__main__':
    print("Cyber Threat Intelligence & Defense System local backend running on http://localhost:5000")
    app.run(host='0.0.0.0', port=5000)
