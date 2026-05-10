import nmap
import logging
logger = logging.getLogger(__name__)

PORT_SERVICE_MAP = {
    21:"FTP", 22:"SSH", 23:"Telnet", 25:"SMTP", 53:"DNS",
    80:"HTTP", 110:"POP3", 111:"RPCbind", 135:"MSRPC",
    139:"NetBIOS", 143:"IMAP", 443:"HTTPS", 445:"SMB",
    512:"Rexec", 513:"Rlogin", 514:"Rsh", 1099:"Java-RMI",
    1524:"Ingreslock", 2049:"NFS", 2121:"FTP-Alt", 3306:"MySQL",
    3389:"RDP", 5432:"PostgreSQL", 5900:"VNC", 6000:"X11",
    6667:"IRC", 8009:"AJP", 8080:"HTTP-Alt", 10000:"Webmin",
    27017:"MongoDB",
}

def detect_services(ip, open_ports):
    if not open_ports:
        return []
    port_str = ",".join(str(p["port"]) for p in open_ports)
    nm = nmap.PortScanner()
    enriched = []
    try:
        nm.scan(hosts=ip, ports=port_str, arguments="-sV -T4 --open")
        for port_info in open_ports:
            port = port_info["port"]
            ep = dict(port_info)
            try:
                if ip in nm.all_hosts() and "tcp" in nm[ip] and port in nm[ip]["tcp"]:
                    d = nm[ip]["tcp"][port]
                    ep["service"] = d.get("name", PORT_SERVICE_MAP.get(port, "unknown"))
                    ep["version"] = d.get("version", "")
                    ep["product"] = d.get("product", "")
                else:
                    ep["service"] = PORT_SERVICE_MAP.get(port, "unknown")
                    ep["version"] = ""
                    ep["product"] = ""
            except:
                ep["service"] = PORT_SERVICE_MAP.get(port, "unknown")
                ep["version"] = ""
                ep["product"] = ""
            enriched.append(ep)
    except Exception as e:
        logger.error(f"nmap failed: {e}")
        for p in open_ports:
            ep = dict(p)
            ep["service"] = PORT_SERVICE_MAP.get(p["port"], "unknown")
            ep["version"] = ""
            ep["product"] = ""
            enriched.append(ep)
    return enriched

def detect_os(ip):
    nm = nmap.PortScanner()
    try:
        nm.scan(hosts=ip, arguments="-O --osscan-guess -T4")
        if ip in nm.all_hosts():
            matches = nm[ip].get("osmatch", [])
            if matches:
                b = matches[0]
                return f"{b['name']} ({b['accuracy']}% accuracy)"
    except Exception as e:
        logger.warning(f"OS detection failed: {e}")
    return "Unknown"
