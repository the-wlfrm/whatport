from pathlib import Path
import json

def parse_nmap_services(
        filepath: str = "/opt/homebrew/share/nmap/nmap-services",
        # protocol_filter: str | None = None,
        output_file: str = "conf/nmap_services.json",
):
    services = {}
    path = Path(filepath)

    if not path.exists():
        return FileNotFoundError("Файл не был обнаружен!")

    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            clear_line = line.split("#")[0].strip()

            if not clear_line:
                continue

            parts = clear_line.split()
            if len(parts) < 3:
                continue

            service_name = parts[0]
            port_proto = parts[1]
            frequency_str = parts[2]

            if service_name == "unknown":
                continue

            port, proto = port_proto.split("/")
            services[port]= {
                "protocol": proto,
                "service": service_name,
                "frequency": frequency_str,
            }

    target = Path(output_file)
    with target.open("w", encoding="utf-8") as json_file:
        json.dump(services, json_file, indent=2, ensure_ascii=False)

    print(f"Готово! Сохранено записей: {len(services)} -> {target.resolve()}")

if __name__ == "__main__":
    parse = parse_nmap_services()
