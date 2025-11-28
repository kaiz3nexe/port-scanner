#!/usr/bin/env python3
"""
Example usage scripts for the port scanner.
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanner import PortScanner, parse_port_spec
from service_detector import ServiceDetector
from reporter import Reporter


def example_1_basic_scan():
    """Example 1: Basic port scan without service detection."""
    print("=" * 70)
    print("EXAMPLE 1: Basic Port Scan")
    print("=" * 70)
    
    target = 'scanme.nmap.org'  # Public test server
    ports = [22, 80, 443, 9929]  # Common ports on scanme.nmap.org
    
    print(f"Scanning {target} on ports {ports}...\n")
    
    scanner = PortScanner(
        target=target,
        ports=ports,
        timeout=3.0,
        max_workers=10,
        verbose=False
    )
    
    results = scanner.scan()
    
    print("\nResults:")
    for result in results:
        if result.state == 'open':
            print(f"  [+] Port {result.port}/tcp is OPEN")
    
    stats = scanner.get_statistics()
    print(f"\nScan completed in {stats['duration']:.2f} seconds")
    print(f"Found {stats['open_ports']} open port(s)")


def example_2_with_service_detection():
    """Example 2: Scan with service detection."""
    print("\n" + "=" * 70)
    print("EXAMPLE 2: Scan with Service Detection")
    print("=" * 70)
    
    target = 'scanme.nmap.org'
    ports = [22, 80]
    
    print(f"Scanning {target} with service detection...\n")
    
    # Scan ports
    scanner = PortScanner(target=target, ports=ports, timeout=3.0, max_workers=10)
    results = scanner.scan()
    
    # Detect services on open ports
    detector = ServiceDetector(timeout=3.0)
    
    print("Results:")
    for result in results:
        if result.state == 'open':
            service, version, banner = detector.detect_service(scanner.target_ip, result.port)
            print(f"  [+] Port {result.port}/tcp")
            print(f"      Service: {service or 'unknown'}")
            if version:
                print(f"      Version: {version}")
            if banner:
                print(f"      Banner: {banner[:60]}...")


def example_3_port_range():
    """Example 3: Scanning a port range."""
    print("\n" + "=" * 70)
    print("EXAMPLE 3: Scanning Port Range")
    print("=" * 70)
    
    # Parse different port specifications
    test_specs = [
        "80",
        "20-25",
        "22,80,443",
        "21-23,80,443,8000-8010"
    ]
    
    print("Port specification parsing examples:\n")
    for spec in test_specs:
        ports = parse_port_spec(spec)
        print(f"  '{spec}' -> {len(ports)} ports: {ports}")


def example_4_generate_reports():
    """Example 4: Generating different report formats."""
    print("\n" + "=" * 70)
    print("EXAMPLE 4: Report Generation")
    print("=" * 70)
    
    from scanner import ScanResult
    from datetime import datetime
    
    # Create sample results
    sample_results = [
        ScanResult(port=22, state='open', service='ssh', version='OpenSSH 8.2'),
        ScanResult(port=80, state='open', service='http', version='nginx 1.18.0'),
        ScanResult(port=443, state='open', service='https', version='nginx 1.18.0'),
        ScanResult(port=8080, state='closed'),
    ]
    
    sample_stats = {
        'target': 'example.com',
        'target_ip': '192.0.2.1',
        'total_ports': 4,
        'scanned_ports': 4,
        'open_ports': 3,
        'closed_ports': 1,
        'filtered_ports': 0,
        'errors': 0,
        'duration': 2.5,
        'scan_rate': 1.6,
        'start_time': datetime.now().isoformat(),
        'end_time': datetime.now().isoformat()
    }
    
    reporter = Reporter(sample_results, sample_stats)
    
    # Generate text report
    print("\nText Report:")
    print(reporter.generate_text(quiet=True))
    
    # Generate JSON (first 300 chars)
    print("\nJSON Report (preview):")
    json_report = reporter.generate_json()
    print(json_report[:300] + "...\n")
    
    # Save reports to files
    print("Saving reports to files...")
    with open('/tmp/scan_report.txt', 'w') as f:
        reporter.generate_text(f)
    print("  - Saved: /tmp/scan_report.txt")
    
    with open('/tmp/scan_report.json', 'w') as f:
        reporter.generate_json(f)
    print("  - Saved: /tmp/scan_report.json")
    
    with open('/tmp/scan_report.csv', 'w') as f:
        reporter.generate_csv(f)
    print("  - Saved: /tmp/scan_report.csv")
    
    with open('/tmp/scan_report.html', 'w') as f:
        reporter.generate_html(f)
    print("  - Saved: /tmp/scan_report.html")


def example_5_localhost_scan():
    """Example 5: Safe local scan for testing."""
    print("\n" + "=" * 70)
    print("EXAMPLE 5: Localhost Scan (Safe for Testing)")
    print("=" * 70)
    
    target = 'localhost'
    ports = [22, 80, 443, 3306, 5432, 6379, 8080]
    
    print(f"Scanning {target} on common service ports...\n")
    
    scanner = PortScanner(target=target, ports=ports, timeout=1.0, max_workers=10)
    results = scanner.scan()
    
    open_count = 0
    print("Results:")
    for result in results:
        if result.state == 'open':
            open_count += 1
            print(f"  [+] Port {result.port}/tcp is OPEN")
    
    if open_count == 0:
        print("  No open ports found (this is normal if no services are running locally)")
    
    print(f"\nScan completed in {scanner.get_scan_duration():.2f} seconds")


def main():
    """Run all examples."""
    print("""
╔═══════════════════════════════════════════════════════════════╗
║           PORT SCANNER - USAGE EXAMPLES                       ║
╚═══════════════════════════════════════════════════════════════╝

This script demonstrates various features of the port scanner.
""")
    
    try:
        # Example 5 - Safe localhost scan (run first as it's safest)
        example_5_localhost_scan()
        
        # Example 3 - Port parsing (no network activity)
        example_3_port_range()
        
        # Example 4 - Report generation (no network activity)
        example_4_generate_reports()
        
        # Examples 1 & 2 - Actual network scanning
        # Note: scanme.nmap.org is a public test server provided by Nmap
        print("\n" + "=" * 70)
        print("NOTE: The following examples will scan scanme.nmap.org")
        print("This is a public test server provided by the Nmap project.")
        print("=" * 70)
        
        response = input("\nProceed with external scan? (y/n): ")
        if response.lower() == 'y':
            example_1_basic_scan()
            example_2_with_service_detection()
        else:
            print("\nSkipped external scanning examples.")
        
        print("\n" + "=" * 70)
        print("Examples completed!")
        print("=" * 70)
        
    except KeyboardInterrupt:
        print("\n\n[!] Examples interrupted by user.")
    except Exception as e:
        print(f"\n[!] Error running examples: {e}")


if __name__ == '__main__':
    main()
