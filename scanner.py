"""
Core port scanner module with multi-threaded TCP connect scanning.
"""

import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass
from datetime import datetime
import time


@dataclass
class ScanResult:
    """Represents the result of scanning a single port."""
    port: int
    state: str  # 'open', 'closed', 'filtered', 'error'
    service: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None
    error: Optional[str] = None


class PortScanner:
    """Multi-threaded TCP port scanner."""
    
    # Common ports for quick scans
    TOP_100_PORTS = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
        143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
        20, 69, 137, 138, 161, 162, 389, 636, 1433, 1434,
        5432, 5800, 8443, 8888, 1521, 2082, 2083, 2086, 2087, 2095,
        2096, 3128, 5000, 5001, 5060, 8000, 8008, 8081, 8082, 8880,
        49, 88, 113, 514, 515, 587, 631, 873, 990, 992,
        1025, 1026, 1027, 1028, 1029, 1110, 1194, 1337, 1720, 2000,
        2001, 2222, 3000, 3001, 3003, 3268, 3269, 3690, 4000, 4001,
        4899, 5003, 5009, 5050, 5051, 5222, 5353, 5432, 5631, 5666,
        5800, 5900, 6000, 6001, 6646, 7000, 7001, 7002, 8009, 9000
    ]
    
    TOP_1000_PORTS = list(range(1, 1001))  # Ports 1-1000 (simplified)
    
    def __init__(
        self,
        target: str,
        ports: List[int],
        timeout: float = 2.0,
        max_workers: int = 100,
        verbose: bool = False
    ):
        """
        Initialize the port scanner.
        
        Args:
            target: Target IP address or hostname
            ports: List of ports to scan
            timeout: Connection timeout in seconds
            max_workers: Maximum number of concurrent threads
            verbose: Enable verbose output
        """
        self.target = target
        self.ports = sorted(ports)
        self.timeout = timeout
        self.max_workers = max_workers
        self.verbose = verbose
        
        # Resolve target to IP
        try:
            self.target_ip = socket.gethostbyname(target)
        except socket.gaierror as e:
            raise ValueError(f"Cannot resolve hostname '{target}': {e}")
        
        # Results storage
        self.results: List[ScanResult] = []
        self.results_lock = threading.Lock()
        
        # Statistics
        self.start_time: Optional[float] = None
        self.end_time: Optional[float] = None
        self.scanned_count = 0
        self.open_count = 0
    
    def scan_port(self, port: int) -> ScanResult:
        """
        Scan a single port using TCP connect.
        
        Args:
            port: Port number to scan
            
        Returns:
            ScanResult object with scan results
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        
        try:
            # Attempt TCP connection
            result = sock.connect_ex((self.target_ip, port))
            
            if result == 0:
                # Port is open
                return ScanResult(port=port, state='open')
            else:
                # Port is closed
                return ScanResult(port=port, state='closed')
                
        except socket.timeout:
            return ScanResult(port=port, state='filtered', error='timeout')
        except socket.error as e:
            return ScanResult(port=port, state='error', error=str(e))
        except Exception as e:
            return ScanResult(port=port, state='error', error=f'Unexpected error: {e}')
        finally:
            sock.close()
    
    def scan(self, progress_callback=None) -> List[ScanResult]:
        """
        Perform the port scan using thread pool.
        
        Args:
            progress_callback: Optional callback function for progress updates
                              Signature: callback(completed: int, total: int, result: ScanResult)
        
        Returns:
            List of ScanResult objects
        """
        self.start_time = time.time()
        total_ports = len(self.ports)
        
        if self.verbose:
            print(f"[*] Starting scan of {self.target} ({self.target_ip})")
            print(f"[*] Scanning {total_ports} ports with {self.max_workers} concurrent threads")
            print(f"[*] Timeout: {self.timeout}s per port\n")
        
        # Use ThreadPoolExecutor for concurrent scanning
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Submit all port scan tasks
            future_to_port = {executor.submit(self.scan_port, port): port 
                             for port in self.ports}
            
            # Process completed scans
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                
                try:
                    result = future.result()
                    
                    with self.results_lock:
                        self.results.append(result)
                        self.scanned_count += 1
                        
                        if result.state == 'open':
                            self.open_count += 1
                    
                    # Call progress callback if provided
                    if progress_callback:
                        progress_callback(self.scanned_count, total_ports, result)
                    
                except Exception as e:
                    # Handle any unexpected errors
                    error_result = ScanResult(
                        port=port,
                        state='error',
                        error=f'Scan failed: {e}'
                    )
                    with self.results_lock:
                        self.results.append(error_result)
                        self.scanned_count += 1
        
        self.end_time = time.time()
        
        # Sort results by port number
        self.results.sort(key=lambda x: x.port)
        
        return self.results
    
    def get_open_ports(self) -> List[ScanResult]:
        """Return only open ports from scan results."""
        return [r for r in self.results if r.state == 'open']
    
    def get_scan_duration(self) -> float:
        """Get scan duration in seconds."""
        if self.start_time and self.end_time:
            return self.end_time - self.start_time
        return 0.0
    
    def get_statistics(self) -> Dict:
        """Get scan statistics."""
        return {
            'target': self.target,
            'target_ip': self.target_ip,
            'total_ports': len(self.ports),
            'scanned_ports': self.scanned_count,
            'open_ports': self.open_count,
            'closed_ports': len([r for r in self.results if r.state == 'closed']),
            'filtered_ports': len([r for r in self.results if r.state == 'filtered']),
            'errors': len([r for r in self.results if r.state == 'error']),
            'duration': self.get_scan_duration(),
            'scan_rate': self.scanned_count / self.get_scan_duration() if self.get_scan_duration() > 0 else 0,
            'start_time': datetime.fromtimestamp(self.start_time).isoformat() if self.start_time else None,
            'end_time': datetime.fromtimestamp(self.end_time).isoformat() if self.end_time else None
        }


def parse_port_spec(port_spec: str) -> List[int]:
    """
    Parse port specification string into list of ports.
    
    Supports:
    - Single port: '80'
    - Range: '1-1000'
    - List: '22,80,443'
    - Mixed: '22,80-100,443,8000-9000'
    
    Args:
        port_spec: Port specification string
        
    Returns:
        List of port numbers
        
    Raises:
        ValueError: If port specification is invalid
    """
    ports = set()
    
    for part in port_spec.split(','):
        part = part.strip()
        
        if '-' in part:
            # Port range
            try:
                start, end = part.split('-', 1)
                start_port = int(start.strip())
                end_port = int(end.strip())
                
                if start_port < 1 or end_port > 65535 or start_port > end_port:
                    raise ValueError(f"Invalid port range: {part}")
                
                ports.update(range(start_port, end_port + 1))
            except (ValueError, AttributeError) as e:
                raise ValueError(f"Invalid port range '{part}': {e}")
        else:
            # Single port
            try:
                port = int(part)
                if port < 1 or port > 65535:
                    raise ValueError(f"Port must be between 1 and 65535: {port}")
                ports.add(port)
            except ValueError as e:
                raise ValueError(f"Invalid port number '{part}': {e}")
    
    return sorted(list(ports))


if __name__ == '__main__':
    # Simple test
    print("Port Scanner Module")
    print("=" * 50)
    
    # Test port parsing
    test_specs = ['80', '1-100', '22,80,443', '22,80-85,443']
    for spec in test_specs:
        ports = parse_port_spec(spec)
        print(f"'{spec}' -> {len(ports)} ports: {ports[:10]}{'...' if len(ports) > 10 else ''}")
