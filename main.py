import argparse
import socket
import sys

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
        ports: int,
        timeout: float = 1.0,
):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return "open" if sock.connect_ex((host, ports)) == 0 else "closed"
    except socket.timeout:
        return "filtered"
    except OSError:
        return "error"

def syn_scan():...

# Own scan
...

if __name__ == "__main__":
    app = argparse.ArgumentParser(
        description="whatport: учебный порт сканер",
        epilog="Пример использования: python3 main.py 192.168.1.1 -p 22,80,443 -sV"
    )
    app.add_argument("target", help="Цель (Host or IP)")
    app.add_argument("-sn", "--ping", action="store_true",
                     help="Только проверка, жив ли хост?")
    app.add_argument("")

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