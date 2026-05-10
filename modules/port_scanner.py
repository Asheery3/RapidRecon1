import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

TOP_100_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 512, 513, 514, 993, 995, 1099, 1524,
    2049, 2121, 3306, 3389, 5432, 5900, 6000, 6667, 8009, 8080,
    8443, 8888, 10000, 27017, 631, 3632, 6200, 8180,
    137, 138, 161, 389, 636, 1433, 1521, 1723, 2000,
    2375, 4848, 5000, 6379, 7001, 7443, 8000,
    8081, 8983, 9000, 9090, 9200, 11211, 32764, 554, 873
]

def _scan_port(ip, port, timeout=1.0):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        if result == 0:
            return {"port": port, "state": "open", "banner": ""}
    except:
        pass
    return None

def scan_ports(ip, ports=None, max_threads=100, timeout=1.0):
    if ports is None:
        ports = TOP_100_PORTS
    open_ports = []
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {executor.submit(_scan_port, ip, port, timeout): port for port in ports}
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
    open_ports.sort(key=lambda x: x["port"])
    return open_ports

def parse_port_range(port_arg):
    if port_arg.lower() == "top100":
        return TOP_100_PORTS
    elif port_arg.lower() == "full":
        return list(range(1, 65536))
    elif "-" in port_arg:
        start, end = port_arg.split("-")
        return list(range(int(start), int(end) + 1))
    elif "," in port_arg:
        return [int(p.strip()) for p in port_arg.split(",")]
    else:
        return [int(port_arg)]
