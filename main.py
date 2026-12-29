import json
import argparse
import socket
import sys
import random
from json import JSONDecodeError

from pathlib import Path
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

def parse_ports(ports_arg: str) -> list:
    ports: set[int] = set()
    for part in ports_arg.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_str, end_str = part.split("-")[0], part.split("-")[1]
            start, end = int(start_str), int(end_str)
            if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
                raise ValueError(f"Некорректный диапазон портов - {part}")
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            if not (1 <= port <= 65535):
                raise ValueError(f"Некорретный порт: {part}")
            ports.add(port)
    return sorted(ports)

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
                    verbose=0,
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

def detect_service(port: int, banner: str | None, services: dict):
    identified = identify_service(banner)
    if identified:
        return identified

    entry = services.get(str(port))
    if isinstance(entry, dict) and entry.get("service"):
        return entry["service"]
    return "unknown"

# Own scan

def scan_host(host: str, ports: list, scan_type: str,
              threads: int, timeout: float, do_version: bool):
    results = []
    services = load_services()

    def worker(port):
        if scan_type == "syn":
            state = syn_scan(host, port, timeout)
        else:
            state = tcp_connection_scan(host, port, timeout)

        entry = services.get(str(port), {})
        service = entry.get("service", "unknown") if isinstance(entry, dict) else "unknown"
        banner = None

        if state == "open" and do_version:
            banner = banner_grabbing(host, port, timeout)
            service = detect_service(port, banner, services)

        return port, state, service, banner

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = [ex.submit(worker, p) for p in ports]
        for fut in as_completed(futures):
            port, state, service, banner = fut.result()
            if state == "open":
                print(f"PORT {port}/tcp {state:<10} {service}")
                if banner:
                    lines = banner.splitlines()
                    if lines:
                        print(f"└─ {lines[0]}")
            results.append((port, state, service))
    return results

if __name__ == "__main__":
    app = argparse.ArgumentParser(
        description="whatport: учебный порт сканер",
        epilog="Пример использования: python3 main.py 192.168.1.1 -p 22,80,443 -sV",
    )
    app.add_argument("target", help="Цель (Host or IP)")
    app.add_argument(
        "-p", "--ports",
        default="21,22,23,25,53,80,110,139,143,443,445,3306,3389,8080",
        help="Порты или диапазоны (например: 22,80,1000-1024)",
    )
    app.add_argument(
        "-T", "--threads",
        type=int,
        default=100,
        help="Количество потоков (по умолчанию 100)",
    )
    app.add_argument(
        "-t", "--timeout",
        type=float,
        default=1.0,
        help="Таймаут в секундах (по умолчанию 1.0)",
    )
    app.add_argument(
        "-sS", "--syn",
        action="store_true",
        help="SYN-скан (stealth, нужен root)",
    )
    app.add_argument(
        "-sV", "--script=banner",
        dest="version",
        action="store_true",
        help="Banner grabbing: узнать используемый сервис",
    )
    app.add_argument(
        "-sn", "--ping",
        action="store_true",
        help="Только проверка, жив ли хост?",
    )
    app.add_argument(
        "-Pn", "--no-ping",
        action="store_true",
        help="Все равно проверить",
    )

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

    if not args.no_ping and not ping_host(ip):
        print(f"[-] Host {ip} не отвечает (используйте -Pn для принудительного скана)")
        sys.exit(0)

    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    scan_type = "syn" if args.syn else "tcp"
    if scan_type == "syn" and not SCAPY_AVAILABLE:
        print("[!] Scapy не установлен, переключаюсь на TCP connect scan.")
        scan_type = "tcp"

    scan_host(
        host=ip,
        ports=ports,
        scan_type=scan_type,
        threads=max(1, args.threads),
        timeout=max(0.1, args.timeout),
        do_version=args.version,
    )