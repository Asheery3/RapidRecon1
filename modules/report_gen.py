import os
import json
import logging
from datetime import datetime
from jinja2 import Environment, FileSystemLoader

logger = logging.getLogger(__name__)

TEMPLATES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")

def generate_html_report(scan_results, output_path="rapidrecon_report.html"):
    env = Environment(loader=FileSystemLoader(TEMPLATES_DIR))
    template = env.get_template("report.html")
    critical_count = 0
    high_count = 0
    medium_count = 0
    total_open_ports = 0
    for host in scan_results.get("hosts", []):
        total_open_ports += len(host.get("findings", []))
        for f in host.get("findings", []):
            level = f.get("risk_level", "")
            if level == "CRITICAL":
                critical_count += 1
            elif level == "HIGH":
                high_count += 1
            elif level == "MEDIUM":
                medium_count += 1
    context = {
        "scan_time":        scan_results.get("scan_time", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        "target_network":   scan_results.get("target_network", "N/A"),
        "hosts":            scan_results.get("hosts", []),
        "total_open_ports": total_open_ports,
        "critical_count":   critical_count,
        "high_count":       high_count,
        "medium_count":     medium_count,
    }
    html_content = template.render(**context)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_content)
    logger.info(f"[+] HTML Report saved: {output_path}")
    return os.path.abspath(output_path)

def generate_json_report(scan_results, output_path="rapidrecon_report.json"):
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(scan_results, f, indent=2, ensure_ascii=False)
    logger.info(f"[+] JSON Report saved: {output_path}")
    return os.path.abspath(output_path)

def build_scan_results(target_network, host_assessments, os_map=None):
    os_map = os_map or {}
    hosts = []
    for assessment in host_assessments:
        host_entry = dict(assessment)
        host_entry["os"] = os_map.get(assessment["ip"], "")
        hosts.append(host_entry)
    return {
        "scan_time":      datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target_network": target_network,
        "hosts":          hosts,
    }
