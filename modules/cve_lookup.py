#!/usr/bin/env python3
import subprocess
import json
import re

def analyze_open_ports(domain, open_ports):
    """
    Analyze CVEs for open ports using Nmap's vulners script
    """
    print(f"\n[*] Analyzing {len(open_ports)} open ports for vulnerabilities...")
    
    results = {}
    
    for port_info in open_ports:
        port = port_info["port"]
        service = port_info["service"]
        
        print(f"\n  [?] Analyzing port {port}/{service}...")
        
        # If Nmap already found vulnerabilities, use them
        if "vulnerabilities" in port_info and port_info["vulnerabilities"]:
            cves = port_info["vulnerabilities"]
            print(f"      [!] Found {len(cves)} vulnerabilities from Nmap!")
            for cve in cves[:5]:
                print(f"          🔴 {cve['id']} (CVSS: {cve['cvss_score']})")
            
            results[f"{service}_{port}"] = {
                "status": "success",
                "service": service,
                "port": port,
                "total": len(cves),
                "cves": cves
            }
        else:
            # Fallback: Run nmap specifically on this port for CVE detection
            print(f"      Running targeted Nmap vulnerability scan on port {port}...")
            
            try:
                cmd = ["nmap", "-p", str(port), "-sV", "--script=vulners", domain]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                
                cves = extract_cves_from_nmap_output(result.stdout)
                
                if cves:
                    print(f"      [!] Found {len(cves)} vulnerabilities!")
                    for cve in cves[:3]:
                        print(f"          🔴 {cve['id']} (CVSS: {cve['cvss_score']})")
                    
                    results[f"{service}_{port}"] = {
                        "status": "success",
                        "service": service,
                        "port": port,
                        "total": len(cves),
                        "cves": cves
                    }
                else:
                    print(f"      [✓] No vulnerabilities found for {service}")
                    results[f"{service}_{port}"] = {
                        "status": "success",
                        "service": service,
                        "port": port,
                        "total": 0,
                        "cves": []
                    }
                    
            except Exception as e:
                print(f"      [!] Error: {e}")
                results[f"{service}_{port}"] = {
                    "status": "error",
                    "message": str(e),
                    "cves": []
                }
    
    return results


def extract_cves_from_nmap_output(output):
    """Extract CVEs from Nmap vulners script output"""
    cves = []
    
    for line in output.split('\n'):
        if 'CVE-' in line:
            import re
            cve_match = re.search(r'(CVE-\d{4}-\d{4,7})', line)
            if cve_match:
                cve_id = cve_match.group(1)
                cvss_match = re.search(r'(\d+\.\d+)', line)
                cvss_score = cvss_match.group(1) if cvss_match else "N/A"
                
                # Extract description
                desc_match = re.search(r'CVE-\d{4}-\d{4,7}\s+(.+?)(?:\s+\d+\.\d+|\s*$)', line)
                description = desc_match.group(1)[:100] if desc_match else ""
                
                cves.append({
                    "id": cve_id,
                    "cvss_score": cvss_score,
                    "description": description,
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                })
    
    return cves
