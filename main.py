import json
import argparse
import socket
import sys
import re
import random
from json import JSONDecodeError

from pathlib import Path
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed

from conf.banner import identify_service

try:
    from scapy.all import IP, TCP as TCPPacket, sr1, send, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

def load_services():
    file_path = Path("conf/nmap_services.json")
    try:
        with file_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return data
    except FileNotFoundError:
        print("Файл не найден...")
        return {}
    except JSONDecodeError:
        print("Файл поврежден...")
        return {}


def ping_host(
        host: str,
        ports: tuple[int, ...] = (80, 443, 22, 445),
        timeout: float = 1.0
) -> bool:
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) == 0:
                return True
    return False

def tcp_connection_scan(
        host: str,
        port: int,
        timeout: float = 1.0,
):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return "open" if sock.connect_ex((host, port)) == 0 else "closed"
    except socket.timeout:
        return "filtered"
    except OSError:
        return "error"

def syn_scan(
        host: str,
        port: int,
        timeout: float = 2.0,
):
    try:
        conf.verb = 0
        src_port = random.randint(1024, 65535)
        pkt = IP(dst=host) / TCPPacket(sport=src_port, dport=port, flags="S")
        r = sr1(pkt, timeout=timeout, verbose=0)

        if r is None:
            return "filtered"
        if r.haslayer(TCPPacket):
            rf = r[TCPPacket].flags
            if rf.S and rf.A:
                send(IP(dst=host) / TCPPacket(
                    sport=src_port, dport=port, flags="R",
                    verbose=0
                ))
                return "open"
            if rf.R:
                return "closed"
        return "filtered"
    except Exception:
        return "error"

def banner_grabbing(
        host: str,
        port: int,
        timeout: float = 2.0,
):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            if port in (80, 443, 8000, 8080, 8443, 8888):
                sock.sendall(b'HEAD / HTTP/1.1\r\nHost: ' + host.encode() + b'\r\n\r\n')
            else:
                sock.sendall(b'\r\n')
            data = sock.recv(2048)
            return data.decode("utf-8", errors="ignore").strip()[:200]
    except Exception:
        return None

def detect_service(port: int, banner):
    services = load_services()
    port_str = str(port)
    if services[port_str]:
        service = identify_service(banner)
        return service
    else:
        return "unknown"

# Own scan
...

if __name__ == "__main__":
    app = argparse.ArgumentParser(
        description="whatport: учебный порт сканер",
        epilog="Пример использования: python3 main.py 192.168.1.1 -p 22,80,443 -sV"
    )
    app.add_argument("target", help="Цель (Host or IP)")
    app.add_argument("-sS", "--syn", action="store_true",
                     help="SYN-скан (stealth, нужен root)")
    app.add_argument("-sV", "--script=banner", action="store_true",
                     help="Banner grabbing: узнать используемый сервис")
    app.add_argument("-sn", "--ping", action="store_true",
                     help="Только проверка, жив ли хост?")
    app.add_argument("-Pn", "--no-ping", action="store_true",
                     help="Все равно проверить")

    args = app.parse_args()

    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[!] Не удалось разрешить {args.target}...")
        sys.exit(1)

    if args.ping:
        if ping_host(ip):
            print(f"[+] Host {ip} is up!")
        else:
            print(f"[-] Host {ip} is down!")
        sys.exit(0)