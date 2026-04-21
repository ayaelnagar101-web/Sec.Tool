#!/usr/bin/env python3
import subprocess
import xml.etree.ElementTree as ET
import tempfile
import os

def scan_ports(domain, ports=None, timing="-T4", scan_type="syn"):
    """
    Scan ports using Nmap (much more accurate and faster)
    
    Args:
        domain: Target domain/IP
        ports: List of ports or None for common ports
        timing: -T0 to -T5 (speed)
        scan_type: "syn" (stealth), "connect" (TCP connect), "udp"
    """
    try:
        host = subprocess.check_output(f"dig +short {domain}", shell=True, text=True).strip().split('\n')[0]
        if not host:
            host = domain
        print(f"[*] Scanning {domain} ({host}) with Nmap")
    except:
        return {"error": f"Could not resolve {domain}"}
    
    # Build nmap command
    cmd = ["nmap", timing, "-sV", "--script=vulners"]
    
    # Set scan type
    if scan_type == "syn":
        cmd.append("-sS")  # SYN stealth scan (requires root)
    elif scan_type == "connect":
        cmd.append("-sT")  # TCP connect scan
    elif scan_type == "udp":
        cmd.append("-sU")  # UDP scan
    
    # Set ports
    if ports:
        if isinstance(ports, list):
            port_str = ",".join(str(p) for p in ports)
        else:
            port_str = str(ports)
        cmd.extend(["-p", port_str])
    else:
        cmd.extend(["--top-ports", "1000"])  # Scan top 1000 ports
    
    # Add output format
    temp_file = tempfile.NamedTemporaryFile(mode='w+', suffix='.xml', delete=False)
    temp_file.close()
    cmd.extend(["-oX", temp_file.name])
    cmd.append(host)
    
    print(f"[*] Running: {' '.join(cmd)}")
    
    try:
        # Run nmap
        subprocess.run(cmd, timeout=300, capture_output=True, text=True)
        
        # Parse XML results
        results = parse_nmap_xml(temp_file.name, domain, host)
        
        # Clean up temp file
        os.unlink(temp_file.name)
        
        return results
        
    except subprocess.TimeoutExpired:
        return {"error": "Nmap scan timed out after 5 minutes"}
    except Exception as e:
        return {"error": f"Nmap scan failed: {str(e)}"}


def parse_nmap_xml(xml_file, domain, host):
    """Parse Nmap XML output"""
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
        
        open_ports = []
        
        for host_elem in root.findall('host'):
            # Get ports
            ports_elem = host_elem.find('ports')
            if ports_elem:
                for port_elem in ports_elem.findall('port'):
                    port_id = int(port_elem.get('portid'))
                    protocol = port_elem.get('protocol')
                    state_elem = port_elem.find('state')
                    service_elem = port_elem.find('service')
                    
                    if state_elem.get('state') == 'open':
                        service_name = service_elem.get('name', 'unknown') if service_elem is not None else 'unknown'
                        version = ""
                        if service_elem is not None:
                            product = service_elem.get('product', '')
                            version = service_elem.get('version', '')
                            if product:
                                service_name = product
                                if version:
                                    service_name += f" {version}"
                        
                        port_info = {
                            "port": port_id,
                            "protocol": protocol,
                            "state": "open",
                            "service": service_name,
                            "version": version
                        }
                        
                        # Get CVE information from vulners script
                        script_elem = port_elem.find('script')
                        if script_elem is not None:
                            cves = parse_vulners_output(script_elem.get('output', ''))
                            if cves:
                                port_info["vulnerabilities"] = cves
                        
                        open_ports.append(port_info)
                        print(f"[+] Port {port_id} ({service_name}) is OPEN")
                        if version:
                            print(f"    Version: {version}")
                        if 'vulnerabilities' in port_info:
                            for cve in port_info['vulnerabilities'][:3]:
                                print(f"    🔴 {cve['id']} (CVSS: {cve['cvss_score']})")
        
        return {
            "host": host,
            "domain": domain,
            "open_ports": open_ports,
            "total_ports_scanned": len(open_ports),
            "open_count": len(open_ports),
            "scan_type": "Nmap SYN + Vulners"
        }
        
    except Exception as e:
        return {"error": f"Failed to parse Nmap results: {str(e)}"}


def parse_vulners_output(output):
    """Parse vulners script output to extract CVEs"""
    cves = []
    lines = output.split('\n')
    
    for line in lines:
        # Look for CVE patterns
        if 'CVE-' in line:
            import re
            cve_match = re.search(r'(CVE-\d{4}-\d{4,7})', line)
            if cve_match:
                cve_id = cve_match.group(1)
                
                # Extract CVSS score
                cvss_match = re.search(r'(\d+\.\d+)\s*(?:https?://)', line)
                cvss_score = cvss_match.group(1) if cvss_match else "N/A"
                
                cves.append({
                    "id": cve_id,
                    "cvss_score": cvss_score,
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                })
    
    return cves
