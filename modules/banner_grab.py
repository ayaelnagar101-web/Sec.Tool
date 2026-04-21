import socket
import ssl

def grab_all_banners(domain, open_ports):
    """
    Grab banners using Nmap's service detection (more accurate)
    """
    print(f"[*] Grabbing banners with Nmap service detection...")
    
    results = []
    
    for port_info in open_ports:
        port = port_info["port"]
        service = port_info.get("service", "unknown")
        version = port_info.get("version", "")
        
        results.append({
            "port": port,
            "service": service,
            "version": version,
            "banner": f"{service} {version}".strip()
        })
        print(f"[*] Port {port}: {service} {version}")
    
    return results
