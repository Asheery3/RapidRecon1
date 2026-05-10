import scapy.all as scapy

def scan(ip_range):
    arp_request = scapy.ARP(pdst=ip_range)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast / arp_request
    
    # IMPORTANT: Change 'eth1' to the interface name you found in 'ip a'
    # Try eth1 or enp0s8
    try:
        answered_list = scapy.srp(arp_request_broadcast, timeout=3, verbose=False, iface="eth1", retry=2)[0]
    except:
        # Fallback if eth1 is not the name
        answered_list = scapy.srp(arp_request_broadcast, timeout=3, verbose=False, retry=2)[0]

    clients_list = []
    for element in answered_list:
        client_dict = {"ip": element[1].psrc, "mac": element[1].hwsrc}
        clients_list.append(client_dict)
        
    return clients_list
