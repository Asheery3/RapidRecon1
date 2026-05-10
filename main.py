import sys
import os
import argparse
import logging
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.host_discovery  import scan as discover_hosts
from modules.port_scanner    import scan_ports, parse_port_range
from modules.service_detector import detect_services, detect_os
from modules.risk_assessor   import assess_host, print_assessment
from modules.report_gen      import generate_html_report, generate_json_report, build_scan_results

try:
    from tqdm import tqdm
    HAS_TQDM = True
except ImportError:
    HAS_TQDM = False

def setup_logging():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[logging.FileHandler("rapidrecon.log"), logging.StreamHandler(sys.stdout)],
    )
    logging.getLogger("scapy").setLevel(logging.ERROR)
    logging.getLogger("nmap").setLevel(logging.WARNING)

logger = logging.getLogger(__name__)

BANNER = """
  ____             _     _ ____
 |  _ \\ __ _ _ __(_) __| |  _ \\ ___  ___ ___  _ __
 | |_) / _\` | '__| |/ _\` | |_) / _ \\/ __/ _ \\| '_ \\
 |  _ < (_| | |  | | (_| |  _ <  __/ (_| (_) | | | |
 |_| \\_\\__,_|_|  |_|\\__,_|_| \\_\\___|\\___\\___/|_| |_|

  Network Security & Reporting Automation Tool
  CET262 – Network Operation and Management | Spring 2026
"""

def build_parser():
    parser = argparse.ArgumentParser(prog="rapidrecon")
    parser.add_argument("-t", "--target",  default="192.168.56.0/24", help="Target subnet or IP")
    parser.add_argument("-p", "--ports",   default="top100", help="top100 | full | 1-1024 | 22,80,443")
    parser.add_argument("-o", "--output",  default="rapidrecon_report", help="Output file base name")
    parser.add_argument("--no-pdf",        action="store_true", help="Skip PDF generation")
    parser.add_argument("--threads",       type=int,   default=100)
    parser.add_argument("--timeout",       type=float, default=1.0)
    return parser

def main():
    os.system("clear")
    print(BANNER)
    parser = build_parser()
    args = parser.parse_args()
    setup_logging()

    port_list = parse_port_range(args.ports)

    print(f"\n{'─'*55}")
    print(f"  PHASE 1  Host Discovery  ({args.target})")
    print(f"{'─'*55}")

    try:
        raw_hosts = discover_hosts(args.target)
    except Exception as e:
        print(f"\n[!] Host discovery failed: {e}")
        print("[!] Make sure you are running with sudo.")
        sys.exit(1)

    if not raw_hosts:
        print("\n[-] No live hosts found.")
        sys.exit(0)

    print(f"\n[+] Found {len(raw_hosts)} live host(s):\n")
    print(f"  {'IP Address':<20}  {'MAC Address'}")
    print(f"  {'─'*20}  {'─'*17}")
    for h in raw_hosts:
        print(f"  {h['ip']:<20}  {h['mac']}")

    host_ips = [h["ip"] for h in raw_hosts]

    print(f"\n{'─'*55}")
    print(f"  PHASE 2  Port Scanning + Service Detection")
    print(f"{'─'*55}")

    all_assessments = []
    os_map = {}

    for ip in host_ips:
        print(f"\n  Scanning {ip} ...")
        open_ports = scan_ports(ip, ports=port_list, max_threads=args.threads, timeout=args.timeout)
        print(f"    [+] {len(open_ports)} open port(s) found")

        if open_ports:
            print(f"    [*] Running service detection ...")
            services = detect_services(ip, open_ports)
        else:
            services = []

        print(f"    [*] Running OS detection ...")
        os_info = detect_os(ip)
        os_map[ip] = os_info

        assessment = assess_host(ip, services)
        assessment["os"] = os_info
        all_assessments.append(assessment)

    print(f"\n{'─'*55}")
    print(f"  PHASE 3  Risk Assessment")
    print(f"{'─'*55}")
    for assessment in all_assessments:
        print_assessment(assessment)

    print(f"\n{'─'*55}")
    print(f"  PHASE 4  Report Generation")
    print(f"{'─'*55}\n")

    scan_results = build_scan_results(
        target_network=args.target,
        host_assessments=all_assessments,
        os_map=os_map,
    )

    html_path = f"{args.output}.html"
    json_path = f"{args.output}.json"

    html_out = generate_html_report(scan_results, html_path)
    print(f"  [+] HTML Report : {html_out}")

    json_out = generate_json_report(scan_results, json_path)
    print(f"  [+] JSON Export : {json_out}")

    print(f"\n{'='*55}")
    print(f"  RapidRecon scan complete!")
    print(f"  Open {html_path} in your browser to view the report.")
    print(f"{'='*55}\n")

if __name__ == "__main__":
    main()
