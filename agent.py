import psutil
import time
import requests
import json
import os

# Configuration
API_URL = "http://localhost:5000/api/report"  # Local Flask API
# If connecting to the cloud dashboard, replace with the Cloud Run URL
# API_URL = "https://your-app-url.run.app/api/agent/report"

def get_system_data():
    cpu_usage = psutil.cpu_percent(interval=1)
    memory = psutil.virtual_memory()
    
    processes = []
    for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_percent']):
        try:
            pinfo = proc.info
            processes.append({
                'id': pinfo['pid'],
                'name': pinfo['name'],
                'cpu': pinfo['cpu_percent'],
                'mem': pinfo['memory_percent'],
                'user': pinfo['username'],
                'status': 'running'
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass
            
    # Sort by CPU and take top 10
    processes = sorted(processes, key=lambda x: x['cpu'], reverse=True)[:10]
    
    return {
        "cpuUsage": cpu_usage,
        "memoryUsage": memory.percent,
        "totalMemory": f"{memory.total / (1024**3):.2f} GB",
        "freeMemory": f"{memory.available / (1024**3):.2f} GB",
        "uptime": int(time.time() - psutil.boot_time()),
        "platform": os.name,
        "processes": processes
    }

def main():
    print("cyber defence system agent started...")
    print(f"Reporting to: {http://localhost:5000/api/report}")
    
    while True:
        try:
            data = get_system_data()
            response = requests.post(API_URL, json=data)
            if response.status_code == 200:
                print(f"[{time.strftime('%H:%M:%S')}] Data reported successfully.")
            else:
                print(f"[{time.strftime('%H:%M:%S')}] Failed to report data: {response.status_code}")
        except Exception as e:
            print(f"Error: {e}")
            
        time.sleep(5)

if __name__ == "__main__":
    main()

