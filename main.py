"""
Network Port Scanner (TCP Connect Scan)
"""

import socket
import threading
import sys
from datetime import datetime  


# Global list to store open ports
open_ports = []
lock = threading.Lock()


def get_target_ip(target):
    """Convert domain name to IP; exit on error."""
    try:
        ip = socket.gethostbyname(target)
        print(f"[+] Target: {target} -> {ip}")
        return ip
    except socket.gaierror:
        print(f"[-] Cannot resolve hostname: {target}")
        sys.exit(1)


def scan_port(port, target_ip):
    """Check if a single port is open."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.0)

    try:
        result = sock.connect_ex((target_ip, port))
        if result == 0:
            with lock:
                open_ports.append(port)
            print(f"[OPEN] Port {port}")
    except (socket.timeout, socket.error):
        pass
    finally:
        sock.close()


def worker(ports_chunk, target_ip):
    """Worker function for each thread."""
    for port in ports_chunk:
        scan_port(port, target_ip)


def main():
    print("=== Network Port Scanner ===")

    # 1. Get target
    target = input("Enter target (IP or domain): ").strip()
    if not target:
        print("[-] Target cannot be empty.")
        return

    target_ip = get_target_ip(target)

    # 2. Get port range
    try:
        start = int(input("Enter start port: "))
        end   = int(input("Enter end port: "))
        if start < 1 or end < 1 or start > 65535 or end > 65535 or start > end:
            print("[-] Invalid port range (1–65535, start <= end).")
            return
    except ValueError:
        print("[-] Enter valid integers for ports.")
        return

    # 3. Split ports among threads
    num_threads = 20
    all_ports = list(range(start, end + 1))
    chunk_size = max(1, len(all_ports) // num_threads)
    chunks = [
        all_ports[i : i + chunk_size] for i in range(0, len(all_ports), chunk_size)
    ]

    # 4. Start threads
    threads = []
    for chunk in chunks:
        t = threading.Thread(target=worker, args=(chunk, target_ip))
        threads.append(t)
        t.start()

    # 5. Wait for all threads
    for t in threads:
        t.join()

        # 6. Print results + SAVE TO FILE
    open_ports.sort()
    print("\n[+] Scan complete!")
    if open_ports:
        print(f"[*] Open ports: {', '.join(map(str, open_ports))}")
        print(f"[*] Total open ports found: {len(open_ports)}")
        
        # SAVE RESULTS AUTOMATICALLY
        filename = f"scan_{target.replace('.', '_')}_{start}-{end}.txt"
        with open(filename, "w") as f:
            f.write(f"=== SCAN RESULTS ===\n")
            f.write(f"Target: {target} ({target_ip})\n")
            f.write(f"Port range: {start}-{end}\n")
            f.write(f"Open ports: {', '.join(map(str, open_ports))}\n")
            f.write(f"Total open: {len(open_ports)}\n")
            f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        print(f"[+] Results saved to: {filename}")
    else:
        print("[*] No open ports found.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted.")


   