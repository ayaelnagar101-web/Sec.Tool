#!/usr/bin/env python3
import socket
import concurrent.futures
import time
import struct
import random

try:
    from scapy.all import IP, TCP, sr1
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

def checksum(data):
    """Calculate checksum for TCP packets"""
    s = 0
    n = len(data) % 2
    for i in range(0, len(data)-n, 2):
        s += (data[i] << 8) + data[i+1]
    if n:
        s += data[-1] << 8
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

def create_syn_packet(source_ip, dest_ip, dest_port, source_port):
    """Create raw SYN packet without Scapy"""
    ip_ihl = 5
    ip_ver = 4
    ip_tos = 0
    ip_tot_len = 40
    ip_id = random.randint(1, 65535)
    ip_frag_off = 0
    ip_ttl = 64
    ip_proto = socket.IPPROTO_TCP
    ip_check = 0
    ip_saddr = socket.inet_aton(source_ip)
    ip_daddr = socket.inet_aton(dest_ip)
    
    ip_header = struct.pack('!BBHHHBBH4s4s',
        (ip_ver << 4) + ip_ihl, ip_tos, ip_tot_len,
        ip_id, ip_frag_off, ip_ttl, ip_proto, ip_check,
        ip_saddr, ip_daddr)
    
    tcp_source = source_port
    tcp_dest = dest_port
    tcp_seq = random.randint(1, 4294967295)
    tcp_ack_seq = 0
    tcp_doff = 5
    tcp_flags = 0x02
    tcp_window = socket.htons(5840)
    tcp_check = 0
    tcp_urg_ptr = 0
    
    tcp_offset_res = (tcp_doff << 4) + 0
    tcp_header = struct.pack('!HHLLBBHHH',
        tcp_source, tcp_dest, tcp_seq, tcp_ack_seq,
        tcp_offset_res, tcp_flags, tcp_window,
        tcp_check, tcp_urg_ptr)
    
    source_address = socket.inet_aton(source_ip)
    dest_address = socket.inet_aton(dest_ip)
    placeholder = 0
    protocol = socket.IPPROTO_TCP
    tcp_length = len(tcp_header)
    
    psh = struct.pack('!4s4sBBH',
        source_address, dest_address, placeholder, protocol, tcp_length)
    psh = psh + tcp_header
    
    tcp_check = checksum(psh)
    
    tcp_header = struct.pack('!HHLLBBHHH',
        tcp_source, tcp_dest, tcp_seq, tcp_ack_seq,
        tcp_offset_res, tcp_flags, tcp_window,
        tcp_check, tcp_urg_ptr)
    
    return ip_header + tcp_header

def syn_scan_scapy(host, port, timeout=2):
    """SYN scan using Scapy"""
    if not SCAPY_AVAILABLE:
        return None
    
    try:
        syn = IP(dst=host)/TCP(dport=port, flags="S")
        response = sr1(syn, timeout=timeout, verbose=0)
        
        if response and response.haslayer(TCP):
            if response.getlayer(TCP).flags == 0x12:  # SYN-ACK
                # Send RST to close connection stealthily
                rst = IP(dst=host)/TCP(dport=port, flags="R", 
                                       seq=response.ack, ack=response.seq+1)
                sr1(rst, timeout=1, verbose=0)
                
                try:
                    service = socket.getservbyport(port)
                except:
                    service = "unknown"
                return {"port": port, "state": "open", "service": service}
    except:
        pass
    return None

def syn_scan_raw(host, port, timeout=2):
    """SYN scan using raw sockets (no Scapy)"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        sock.settimeout(timeout)
        source_ip = socket.gethostbyname(socket.gethostname())
        source_port = random.randint(1024, 65535)
        packet = create_syn_packet(source_ip, host, port, source_port)
        sock.sendto(packet, (host, 0))
        sock.close()
        return None
    except:
        return None

def scan_ports(domain, ports=None, timing="T5", use_scapy=True):
    """Main port scanning function"""
    try:
        host = socket.gethostbyname(domain)
        print(f"[*] Scanning {domain} ({host})")
    except:
        return {"error": f"Could not resolve {domain}"}
    
    # Timing settings
    timing_settings = {
        "T0": {"timeout": 2, "max_workers": 50},
        "T1": {"timeout": 1.5, "max_workers": 100},
        "T2": {"timeout": 1, "max_workers": 200},
        "T3": {"timeout": 0.8, "max_workers": 500},
        "T4": {"timeout": 0.5, "max_workers": 1000},
        "T5": {"timeout": 0.3, "max_workers": 2000},
    }
    
    settings = timing_settings.get(timing, timing_settings["T5"])
    timeout = settings["timeout"]
    max_workers = settings["max_workers"]
    
    if ports:
        ports_to_scan = ports
    else:
        ports_to_scan = list(range(1, 10001))  # Top 10000 ports
    
    print(f"[*] Scanning {len(ports_to_scan)} ports with {max_workers} threads...")
    
    open_ports = []
    start_time = time.time()
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        if use_scapy and SCAPY_AVAILABLE:
            futures = {executor.submit(syn_scan_scapy, host, port, timeout): port 
                      for port in ports_to_scan}
        else:
            futures = {executor.submit(syn_scan_raw, host, port, timeout): port 
                      for port in ports_to_scan}
        
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
                print(f"[+] Port {result['port']} ({result['service']}) is OPEN")
    
    elapsed_time = time.time() - start_time
    print(f"[*] Scan completed in {elapsed_time:.2f} seconds")
    print(f"[*] Found {len(open_ports)} open ports")
    
    return {
        "host": host,
        "domain": domain,
        "open_ports": open_ports,
        "total_ports_scanned": len(ports_to_scan),
        "open_count": len(open_ports),
        "scan_duration": elapsed_time,
        "timing": timing,
        "scan_type": "SYN Stealth"
    }
