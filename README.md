# pentesting tool
# this tool perform port scanning
#!/usr/bin/env python3

import socket
import threading
import queue
from datetime import datetime

target = input("Target IP/Hostname: ").strip()

try:
    target_ip = socket.gethostbyname(target)
except socket.gaierror:
    print("[-] Unable to resolve host.")
    exit()

start_port = int(input("Start Port: "))
end_port = int(input("End Port: "))
threads = int(input("Threads (e.g. 100): ") or "100")

print(f"\nScanning {target} ({target_ip})")
print(f"Ports: {start_port}-{end_port}")
print(f"Started: {datetime.now()}\n")

q = queue.Queue()
lock = threading.Lock()
results = []

def scan():
    while True:
        try:
            port = q.get_nowait()
        except queue.Empty:
            break

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)

        try:
            if sock.connect_ex((target_ip, port)) == 0:
                banner = ""

                try:
                    sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = sock.recv(1024).decode(errors="ignore").strip()
                    banner = banner.replace("\r", " ").replace("\n", " ")
                except Exception:
                    banner = "No banner"

                with lock:
                    results.append((port, banner))
                    print(f"[OPEN] Port {port}")
            sock.close()

        except Exception:
            pass

        q.task_done()

for port in range(start_port, end_port + 1):
    q.put(port)

workers = []

for _ in range(threads):
    t = threading.Thread(target=scan)
    t.daemon = True
    t.start()
    workers.append(t)

q.join()

print("\n========== RESULTS ==========")

for port, banner in sorted(results):
    print(f"Port {port}")
    print(f"Banner: {banner}")
    print("-" * 50)

with open("scan_results.txt", "w") as f:
    f.write(f"Target: {target} ({target_ip})\n")
    f.write(f"Scan Time: {datetime.now()}\n\n")

    for port, banner in sorted(results):
        f.write(f"Port {port}\n")
        f.write(f"Banner: {banner}\n")
        f.write("-" * 50 + "\n")

print("\nResults saved to scan_results.txt")