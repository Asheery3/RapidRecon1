RISK_DB = {
    21:    {"level": "CRITICAL", "reason": "FTP transmits credentials in plaintext",
            "recommendation": "Disable FTP. Use SFTP (port 22) instead."},
    22:    {"level": "LOW",      "reason": "SSH is generally secure but must be hardened",
            "recommendation": "Disable root login, use key-based auth, change default port."},
    23:    {"level": "CRITICAL", "reason": "Telnet sends all data including passwords in plaintext",
            "recommendation": "Immediately disable Telnet. Replace with SSH."},
    25:    {"level": "HIGH",     "reason": "Open SMTP can be used for spam/relay abuse",
            "recommendation": "Restrict relay, require authentication, use TLS."},
    53:    {"level": "MEDIUM",   "reason": "Open DNS can be abused for amplification attacks",
            "recommendation": "Restrict to internal use only. Enable DNSSEC."},
    80:    {"level": "MEDIUM",   "reason": "HTTP traffic is unencrypted",
            "recommendation": "Redirect to HTTPS. Enable HSTS."},
    111:   {"level": "HIGH",     "reason": "RPCbind can expose sensitive RPC services",
            "recommendation": "Block port 111 at firewall."},
    139:   {"level": "HIGH",     "reason": "NetBIOS exposes network information",
            "recommendation": "Disable NetBIOS if not needed. Block at firewall."},
    445:   {"level": "CRITICAL", "reason": "SMB is the attack vector for WannaCry, EternalBlue",
            "recommendation": "Block externally. Patch MS17-010. Disable SMBv1."},
    512:   {"level": "CRITICAL", "reason": "Rexec allows remote command execution without encryption",
            "recommendation": "Disable rexec service immediately. Use SSH."},
    513:   {"level": "CRITICAL", "reason": "Rlogin is unauthenticated remote login",
            "recommendation": "Disable rlogin service immediately. Use SSH."},
    514:   {"level": "CRITICAL", "reason": "RSH executes commands without authentication",
            "recommendation": "Disable rsh service immediately. Use SSH."},
    1099:  {"level": "CRITICAL", "reason": "Java RMI registry can lead to Remote Code Execution",
            "recommendation": "Restrict access. Use SSL for RMI."},
    1524:  {"level": "CRITICAL", "reason": "Ingreslock is a known backdoor port",
            "recommendation": "Service should not be running. Investigate for compromise."},
    2049:  {"level": "HIGH",     "reason": "NFS shares can expose sensitive files",
            "recommendation": "Restrict NFS exports. Block external access."},
    3306:  {"level": "HIGH",     "reason": "MySQL exposed to network",
            "recommendation": "Bind to localhost only. Firewall the port."},
    3389:  {"level": "HIGH",     "reason": "RDP is frequently brute-forced",
            "recommendation": "Use VPN before RDP. Enable NLA."},
    5432:  {"level": "HIGH",     "reason": "PostgreSQL exposed to network",
            "recommendation": "Bind to localhost only."},
    5900:  {"level": "HIGH",     "reason": "VNC often uses weak/no authentication",
            "recommendation": "Use VPN + VNC. Set strong password."},
    6000:  {"level": "HIGH",     "reason": "X11 display server can allow GUI hijacking",
            "recommendation": "Disable X11 forwarding. Block port at firewall."},
    8009:  {"level": "HIGH",     "reason": "AJP connector vulnerable to Ghostcat CVE-2020-1938",
            "recommendation": "Disable AJP or upgrade Tomcat."},
    8080:  {"level": "MEDIUM",   "reason": "HTTP alternate port, unencrypted traffic",
            "recommendation": "Use HTTPS. Restrict access if used for admin interfaces."},
    10000: {"level": "HIGH",     "reason": "Webmin admin panel exposed to network",
            "recommendation": "Restrict by IP. Use HTTPS. Apply all patches."},
    27017: {"level": "HIGH",     "reason": "MongoDB exposed with no auth by default",
            "recommendation": "Enable authentication. Bind to localhost."},
}

RISK_WEIGHTS = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 5, "INFO": 1}

RISK_COLORS = {
    "CRITICAL": "\033[91m",
    "HIGH":     "\033[93m",
    "MEDIUM":   "\033[94m",
    "LOW":      "\033[92m",
    "INFO":     "\033[96m",
    "RESET":    "\033[0m",
}

def assess_port(port):
    if port in RISK_DB:
        return RISK_DB[port]
    return {
        "level": "INFO",
        "reason": f"Port {port} is open and listening",
        "recommendation": "Investigate if this service is necessary.",
    }

def assess_host(ip, services):
    findings = []
    total_score = 0
    for svc in services:
        port = svc["port"]
        risk = assess_port(port)
        score = RISK_WEIGHTS.get(risk["level"], 1)
        total_score += score
        findings.append({
            "port":           port,
            "service":        svc.get("service", "unknown"),
            "product":        svc.get("product", ""),
            "version":        svc.get("version", ""),
            "risk_level":     risk["level"],
            "reason":         risk["reason"],
            "recommendation": risk["recommendation"],
            "score":          score,
        })
    overall_score = min(total_score, 100)
    if overall_score >= 70:
        overall_risk = "CRITICAL"
    elif overall_score >= 40:
        overall_risk = "HIGH"
    elif overall_score >= 20:
        overall_risk = "MEDIUM"
    elif overall_score >= 5:
        overall_risk = "LOW"
    else:
        overall_risk = "INFO"
    level_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    findings.sort(key=lambda x: level_order.index(x["risk_level"]))
    return {"ip": ip, "findings": findings, "risk_score": overall_score, "overall_risk": overall_risk}

def print_assessment(assessment):
    c = RISK_COLORS
    ip = assessment["ip"]
    score = assessment["risk_score"]
    overall = assessment["overall_risk"]
    color = c.get(overall, c["RESET"])
    print(f"\n{'='*60}")
    print(f"  RISK ASSESSMENT: {ip}")
    print(f"  Overall Risk : {color}{overall}{c['RESET']}")
    print(f"  Risk Score   : {color}{score}/100{c['RESET']}")
    print(f"{'='*60}")
    for f in assessment["findings"]:
        lvl_color = c.get(f["risk_level"], c["RESET"])
        svc_str = f"{f['product']} {f['version']}".strip() or f["service"]
        print(f"\n  Port  : {f['port']}/tcp  ({svc_str})")
        print(f"  Risk  : {lvl_color}{f['risk_level']}{c['RESET']}")
        print(f"  Why   : {f['reason']}")
        print(f"  Fix   : {f['recommendation']}")
