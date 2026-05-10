import scapy.all as scapy
import sys

try:
    with open("lab_info.txt", "r") as f:
        lines = f.readlines()
        target_ip = ""
        for line in lines:
            if "IP Address" in line:
                target_ip = line.split(":")[1].strip()
                break
        
        if not target_ip:
            print("Could not find IP Address in lab_info.txt")
            sys.exit()
            
except FileNotFoundError:
    print("lab_info.txt not found!")
    sys.exit()

print(f"Testing connection to: {target_ip}")

try:
    arp_request = scapy.ARP(pdst=target_ip)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast/arp_request
    answered_list = scapy.srp(arp_request_broadcast, timeout=2, verbose=False)[0]

    if answered_list:
        print(f"Success! Device found at {target_ip}")
        for sent, received in answered_list:
            print(f"MAC Address: {received.hwsrc}")
    else:
        print("Result: Target is down or unreachable.")
        
except Exception as e:
    print(f"An error occurred: {e}")
