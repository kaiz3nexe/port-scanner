#!/usr/bin/env python3
"""
Network Port Scanner - Main CLI Entry Point

A multi-threaded port scanner with service detection and multiple report formats.
"""

import sys
import argparse
from typing import List
import signal

try:
    from colorama import init as colorama_init, Fore, Style
    from tqdm import tqdm
    COLORAMA_AVAILABLE = True
    TQDM_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False
    TQDM_AVAILABLE = False

from scanner import PortScanner, parse_port_spec
from service_detector import ServiceDetector, format_service_info
from reporter import Reporter, save_report


# Global flag for graceful shutdown
shutdown_requested = False


def signal_handler(sig, frame):
    """Handle Ctrl+C gracefully."""
    global shutdown_requested
    shutdown_requested = True
    print("\n[!] Scan interrupted by user. Generating partial results...")


def print_banner():
    """Print application banner."""
    banner = """
╔═══════════════════════════════════════════════════════════════╗
║              NETWORK PORT SCANNER v1.0                        ║
║       Multi-threaded TCP Scanner with Service Detection       ║
╚═══════════════════════════════════════════════════════════════╝
    """
    print(banner)


def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description='Network Port Scanner - Identify open ports and services',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s 192.168.1.1                    # Scan common ports
  %(prog)s example.com -p 80,443          # Scan specific ports
  %(prog)s 192.168.1.1 -p 1-1000          # Scan port range
  %(prog)s example.com --fast -sV         # Fast scan with service detection
  %(prog)s 192.168.1.1 --full -f json -o results.json  # Full scan, JSON output

WARNING: Only scan systems you own or have permission to test.
        """
    )
    
    # Positional arguments
    parser.add_argument('target', help='Target IP address or hostname')
    
    # Port specification
    parser.add_argument('-p', '--ports', default='top1000',
                       help='Port specification: single (80), range (1-1000), list (22,80,443), or "top100"/"top1000" (default: top1000)')
    
    # Scan options
    parser.add_argument('-sV', '--service-detect', action='store_true',
                       help='Enable service version detection (slower)')
    parser.add_argument('-t', '--timeout', type=float, default=2.0,
                       help='Connection timeout in seconds (default: 2.0)')
    parser.add_argument('-c', '--concurrent', type=int, default=100,
                       help='Number of concurrent threads (default: 100)')
    
    # Preset scan types
    parser.add_argument('--fast', action='store_true',
                       help='Fast scan (top 100 ports)')
    parser.add_argument('--full', action='store_true',
                       help='Full scan (all 65535 ports)')
    
    # Output options
    parser.add_argument('-f', '--format', choices=['text', 'json', 'csv', 'html'],
                       default='text', help='Output format (default: text)')
    parser.add_argument('-o', '--output', help='Output file (default: stdout)')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Verbose output (show banners and details)')
    parser.add_argument('-q', '--quiet', action='store_true',
                       help='Quiet mode (only show open ports)')
    
    # Additional options
    parser.add_argument('--no-color', action='store_true',
                       help='Disable colored output')
    parser.add_argument('--no-banner', action='store_true',
                       help='Suppress application banner')
    
    return parser.parse_args()


def get_ports_to_scan(args) -> List[int]:
    """Determine which ports to scan based on arguments."""
    if args.full:
        return list(range(1, 65536))
    elif args.fast:
        return PortScanner.TOP_100_PORTS
    elif args.ports == 'top100':
        return PortScanner.TOP_100_PORTS
    elif args.ports == 'top1000':
        return PortScanner.TOP_1000_PORTS
    else:
        try:
            return parse_port_spec(args.ports)
        except ValueError as e:
            print(f"[!] Error: {e}", file=sys.stderr)
            sys.exit(1)


def progress_callback(completed, total, result, pbar=None, use_color=True):
    """Callback for progress updates during scan."""
    if pbar:
        pbar.update(1)
    
    # Print open ports as they're found
    if result.state == 'open':
        if COLORAMA_AVAILABLE and use_color:
            port_str = f"{Fore.GREEN}[+] {result.port}/tcp{Style.RESET_ALL}"
            status_str = f"{Fore.GREEN}open{Style.RESET_ALL}"
        else:
            port_str = f"[+] {result.port}/tcp"
            status_str = "open"
        
        service_info = ''
        if result.service:
            service_info = f" ({result.service}"
            if result.version:
                service_info += f" {result.version}"
            service_info += ")"
        
        # Print above progress bar if available
        if pbar:
            pbar.write(f"{port_str:<20} {status_str:<15} {service_info}")
        else:
            print(f"{port_str:<20} {status_str:<15} {service_info}")


def main():
    """Main application entry point."""
    global shutdown_requested
    
    # Parse arguments
    args = parse_arguments()
    
    # Initialize colorama if available and not disabled
    use_color = COLORAMA_AVAILABLE and not args.no_color
    if use_color:
        colorama_init()
    
    # Print banner
    if not args.no_banner and not args.quiet:
        print_banner()
    
    # Register signal handler for Ctrl+C
    signal.signal(signal.SIGINT, signal_handler)
    
    # Legal warning
    if not args.quiet:
        warning = "[!] WARNING: Only scan systems you own or have explicit permission to test."
        if use_color:
            warning = f"{Fore.YELLOW}{warning}{Style.RESET_ALL}"
        print(warning)
        print()
    
    # Get ports to scan
    try:
        ports = get_ports_to_scan(args)
    except Exception as e:
        print(f"[!] Error determining ports to scan: {e}", file=sys.stderr)
        return 1
    
    if not args.quiet:
        print(f"[*] Target: {args.target}")
        print(f"[*] Ports to scan: {len(ports)}")
        print(f"[*] Concurrent threads: {args.concurrent}")
        print(f"[*] Timeout: {args.timeout}s")
        if args.service_detect:
            print(f"[*] Service detection: Enabled")
        print()
    
    # Create scanner
    try:
        scanner = PortScanner(
            target=args.target,
            ports=ports,
            timeout=args.timeout,
            max_workers=args.concurrent,
            verbose=args.verbose
        )
    except ValueError as e:
        print(f"[!] Error: {e}", file=sys.stderr)
        return 1
    
    # Start scan with progress bar
    pbar = None
    if TQDM_AVAILABLE and not args.quiet:
        pbar = tqdm(total=len(ports), desc="Scanning", unit="port")
    
    def callback(completed, total, result):
        progress_callback(completed, total, result, pbar, use_color)
    
    try:
        results = scanner.scan(progress_callback=callback if not args.quiet else None)
    except Exception as e:
        print(f"\n[!] Scan error: {e}", file=sys.stderr)
        return 1
    finally:
        if pbar:
            pbar.close()
    
    # Service detection on open ports
    if args.service_detect:
        open_ports = [r.port for r in results if r.state == 'open']
        
        if open_ports:
            if not args.quiet:
                print(f"\n[*] Performing service detection on {len(open_ports)} open ports...")
            
            detector = ServiceDetector(timeout=args.timeout)
            
            for result in results:
                if result.state == 'open':
                    try:
                        service, version, banner = detector.detect_service(scanner.target_ip, result.port)
                        result.service = service
                        result.version = version
                        result.banner = banner
                    except Exception as e:
                        if args.verbose:
                            print(f"[!] Service detection failed for port {result.port}: {e}")
    
    # Get statistics
    stats = scanner.get_statistics()
    
    # Generate report
    reporter = Reporter(results, stats)
    
    # Output report
    if args.output:
        # Save to file
        try:
            with open(args.output, 'w') as f:
                if args.format == 'text':
                    reporter.generate_text(f, verbose=args.verbose, quiet=args.quiet)
                elif args.format == 'json':
                    reporter.generate_json(f)
                elif args.format == 'csv':
                    reporter.generate_csv(f)
                elif args.format == 'html':
                    reporter.generate_html(f)
            
            if not args.quiet:
                print(f"\n[+] Report saved to: {args.output}")
        except Exception as e:
            print(f"\n[!] Error saving report: {e}", file=sys.stderr)
            return 1
    else:
        # Print to stdout
        if not args.quiet:
            print()  # Blank line before report
        
        if args.format == 'text':
            print(reporter.generate_text(verbose=args.verbose, quiet=args.quiet))
        elif args.format == 'json':
            print(reporter.generate_json())
        elif args.format == 'csv':
            print(reporter.generate_csv())
        elif args.format == 'html':
            print(reporter.generate_html())
    
    # Print summary
    if not args.quiet and not args.output:
        print()
        summary = f"[+] Scan completed: {stats['open_ports']} open ports found in {stats['duration']:.2f}s"
        if use_color:
            summary = f"{Fore.GREEN}{summary}{Style.RESET_ALL}"
        print(summary)
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
