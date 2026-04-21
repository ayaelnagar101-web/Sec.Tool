#!/usr/bin/env python3
import socket
import ssl
import re
import requests
import time
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Optional

def get_service_version(host: str, port: int, service: str) -> Dict:
    """Grab real banner and detect version"""
    try:
        banner = None
        version = "unknown"
        product = service
        
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        
        # Handle SSL
        if port == 443:
            try:
                context = ssl.create_default_context()
                sock = context.wrap_socket(sock, server_hostname=host)
            except:
                pass
        
        sock.connect((host, port))
        
        # Send probes based on service
        probes = {
            21: b"USER anonymous\r\n",
            22: b"",  # SSH sends banner automatically
            25: b"EHLO test.com\r\n",
            80: f"HEAD / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode(),
            443: f"HEAD / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode(),
            3306: b"\x00\x00\x00\x0a\x0d\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            5432: b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
            6379: b"INFO\r\n",
        }
        
        if port in probes and probes[port]:
            sock.send(probes[port])
        
        # Receive banner
        banner_data = sock.recv(1024)
        banner = banner_data.decode('utf-8', errors='ignore')
        sock.close()
        
        # Extract version from banner
        if service == "ssh" and banner:
            match = re.search(r'SSH-([\d\.]+)', banner)
            if match:
                version = match.group(1)
                product = "OpenSSH"
        
        elif service == "http" and banner:
            match = re.search(r'Server:\s*([^/\r\n]+)(?:/([\d\.]+))?', banner, re.IGNORECASE)
            if match:
                product = match.group(1)
                version = match.group(2) if match.group(2) else "unknown"
        
        elif service == "ftp" and banner:
            match = re.search(r'([\d\.]+)', banner)
            if match:
                version = match.group(1)
        
        return {
            "port": port,
            "service": service,
            "product": product,
            "version": version,
            "banner": banner[:200] if banner else None
        }
    except Exception as e:
        return {
            "port": port,
            "service": service,
            "product": service,
            "version": "unknown",
            "banner": None,
            "error": str(e)
        }

def search_cves_nvd(service: str, version: str, product: str = None) -> List[Dict]:
    """Search for REAL CVEs using NVD API"""
    if version == "unknown" or not version:
        return []
    
    cves = []
    search_term = f"{product or service} {version}"
    
    try:
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = {
            "keywordSearch": search_term,
            "resultsPerPage": 20
        }
        
        headers = {"User-Agent": "VulnerabilityScanner/1.0"}
        
        print(f"      Querying NVD for: {search_term}")
        response = requests.get(url, params=params, headers=headers, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            
            for vuln in data.get("vulnerabilities", []):
                cve_data = vuln.get("cve", {})
                cve_id = cve_data.get("id")
                
                # Get description
                descriptions = cve_data.get("descriptions", [])
                description = ""
                for desc in descriptions:
                    if desc.get("lang") == "en":
                        description = desc.get("value", "")
                        break
                
                # Get CVSS score
                metrics = cve_data.get("metrics", {})
                cvss_score = "N/A"
                severity = "N/A"
                
                if "cvssMetricV31" in metrics:
                    cvss = metrics["cvssMetricV31"][0].get("cvssData", {})
                    cvss_score = cvss.get("baseScore", "N/A")
                    severity = cvss.get("baseSeverity", "N/A")
                elif "cvssMetricV30" in metrics:
                    cvss = metrics["cvssMetricV30"][0].get("cvssData", {})
                    cvss_score = cvss.get("baseScore", "N/A")
                    severity = cvss.get("baseSeverity", "N/A")
                elif "cvssMetricV2" in metrics:
                    cvss = metrics["cvssMetricV2"][0].get("cvssData", {})
                    cvss_score = cvss.get("baseScore", "N/A")
                
                # Check for exploits in references
                references = cve_data.get("references", [])
                has_exploit = any("exploit" in ref.get("url", "").lower() for ref in references)
                
                # Get CWE
                weaknesses = cve_data.get("weaknesses", [])
                cwe = None
                if weaknesses:
                    cwe = weaknesses[0].get("description", [{}])[0].get("value", "N/A")
                
                # Get published date
                published = cve_data.get("published", "")
                
                cves.append({
                    "id": cve_id,
                    "description": description[:300] + "..." if len(description) > 300 else description,
                    "cvss_score": cvss_score,
                    "severity": severity,
                    "cwe": cwe,
                    "published": published[:10] if published else "Unknown",
                    "has_exploit": has_exploit,
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                })
                
                if len(cves) >= 10:  # Limit to top 10 CVEs
                    break
                    
        elif response.status_code == 403:
            # Rate limited, wait and retry once
            time.sleep(6)
            return search_cves_nvd(service, version, product)
            
    except Exception as e:
        print(f"      API Error: {e}")
    
    return cves

def analyze_open_ports(domain: str, open_ports: List[Dict]) -> Dict:
    """Analyze open ports for vulnerabilities"""
    print(f"\n[*] Analyzing {len(open_ports)} open ports for vulnerabilities...")
    
    results = {
        "domain": domain,
        "analyzed_ports": [],
        "total_vulnerabilities": 0,
        "critical_vulnerabilities": 0
    }
    
    def analyze_port(port_info):
        port = port_info["port"]
        service = port_info["service"]
        
        print(f"\n  [?] Analyzing port {port}/{service}...")
        
        # Get real version
        version_info = get_service_version(domain, port, service)
        
        print(f"      Product: {version_info['product']}")
        print(f"      Version: {version_info['version']}")
        
        if version_info['banner']:
            print(f"      Banner: {version_info['banner'][:80]}...")
        
        # Search for CVEs
        cves = []
        if version_info['version'] != "unknown":
            cves = search_cves_nvd(
                version_info['service'],
                version_info['version'],
                version_info['product']
            )
            
            if cves:
                print(f"      [!] Found {len(cves)} potential CVEs!")
                critical_count = sum(1 for c in cves if c.get('severity') == 'CRITICAL')
                high_count = sum(1 for c in cves if c.get('severity') == 'HIGH')
                
                if critical_count > 0:
                    print(f"          🔴 CRITICAL: {critical_count}")
                if high_count > 0:
                    print(f"          🟠 HIGH: {high_count}")
                
                # Display top 3 CVEs
                for cve in cves[:3]:
                    severity_icon = "🔴" if cve['severity'] == "CRITICAL" else "🟠" if cve['severity'] == "HIGH" else "🟡"
                    print(f"          {severity_icon} {cve['id']} (CVSS: {cve['cvss_score']}) - {cve['severity']}")
            else:
                print(f"      [✓] No known CVEs found")
        else:
            print(f"      [i] Could not determine version")
        
        return {
            "port_info": version_info,
            "cves": cves,
            "vulnerability_count": len(cves)
        }
    
    # Analyze ports in parallel
    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(analyze_port, port_info) for port_info in open_ports]
        
        for future in futures:
            result = future.result()
            results["analyzed_ports"].append(result)
            results["total_vulnerabilities"] += result["vulnerability_count"]
            results["critical_vulnerabilities"] += sum(1 for c in result["cves"] if c.get('severity') == 'CRITICAL')
    
    return results
