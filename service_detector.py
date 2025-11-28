"""
Service detection module for identifying services and versions on open ports.
"""

import socket
import re
import json
from typing import Optional, Dict, List, Tuple
from pathlib import Path


class ServiceDetector:
    """Detects services running on open ports via banner grabbing."""
    
    def __init__(self, signatures_file: str = 'services.json', timeout: float = 3.0):
        """
        Initialize service detector.
        
        Args:
            signatures_file: Path to service signatures JSON file
            timeout: Timeout for banner grabbing operations
        """
        self.timeout = timeout
        self.signatures = self._load_signatures(signatures_file)
    
    def _load_signatures(self, signatures_file: str) -> Dict:
        """Load service signatures from JSON file."""
        try:
            file_path = Path(__file__).parent / signatures_file
            if file_path.exists():
                with open(file_path, 'r') as f:
                    return json.load(f)
        except Exception as e:
            print(f"[!] Warning: Could not load signatures file: {e}")
        
        # Return default signatures if file not found
        return self._get_default_signatures()
    
    def _get_default_signatures(self) -> Dict:
        """Return default service signatures."""
        return {
            "services": {
                "21": {"name": "ftp", "probes": [""]},
                "22": {"name": "ssh", "probes": [""]},
                "23": {"name": "telnet", "probes": [""]},
                "25": {"name": "smtp", "probes": [""]},
                "53": {"name": "dns", "probes": []},
                "80": {"name": "http", "probes": ["GET / HTTP/1.0\r\n\r\n"]},
                "110": {"name": "pop3", "probes": [""]},
                "143": {"name": "imap", "probes": [""]},
                "443": {"name": "https", "probes": ["GET / HTTP/1.0\r\n\r\n"]},
                "445": {"name": "smb", "probes": []},
                "1433": {"name": "mssql", "probes": []},
                "3306": {"name": "mysql", "probes": []},
                "3389": {"name": "rdp", "probes": []},
                "5432": {"name": "postgresql", "probes": []},
                "5900": {"name": "vnc", "probes": [""]},
                "6379": {"name": "redis", "probes": []},
                "8080": {"name": "http-proxy", "probes": ["GET / HTTP/1.0\r\n\r\n"]},
                "8443": {"name": "https-alt", "probes": ["GET / HTTP/1.0\r\n\r\n"]},
                "27017": {"name": "mongodb", "probes": []}
            },
            "patterns": [
                {
                    "pattern": "SSH-([0-9.]+)-OpenSSH[_-]([0-9.]+[a-z0-9]*)",
                    "service": "ssh",
                    "version_template": "OpenSSH {1}"
                },
                {
                    "pattern": "SSH-([0-9.]+)-(.*)",
                    "service": "ssh",
                    "version_template": "{1}"
                },
                {
                    "pattern": "220.*FTP",
                    "service": "ftp",
                    "version_template": "FTP"
                },
                {
                    "pattern": "220 (.*) FTP",
                    "service": "ftp",
                    "version_template": "{0}"
                },
                {
                    "pattern": "HTTP/1\\.[01] \\d+ ",
                    "service": "http",
                    "version_template": "HTTP"
                },
                {
                    "pattern": "Server: ([^\\r\\n]+)",
                    "service": "http",
                    "version_template": "{0}"
                },
                {
                    "pattern": "220.*SMTP",
                    "service": "smtp",
                    "version_template": "SMTP"
                },
                {
                    "pattern": "220 (.*) ESMTP",
                    "service": "smtp",
                    "version_template": "{0}"
                },
                {
                    "pattern": "\\+OK.*POP3",
                    "service": "pop3",
                    "version_template": "POP3"
                },
                {
                    "pattern": "\\* OK.*IMAP",
                    "service": "imap",
                    "version_template": "IMAP"
                },
                {
                    "pattern": "RFB ([0-9.]+)",
                    "service": "vnc",
                    "version_template": "VNC {0}"
                },
                {
                    "pattern": "mysql_native_password",
                    "service": "mysql",
                    "version_template": "MySQL"
                },
                {
                    "pattern": "PostgreSQL",
                    "service": "postgresql",
                    "version_template": "PostgreSQL"
                }
            ]
        }
    
    def grab_banner(self, host: str, port: int, probe: str = "") -> Optional[str]:
        """
        Grab banner from a service by connecting and optionally sending a probe.
        
        Args:
            host: Target host
            port: Target port
            probe: Optional probe string to send
            
        Returns:
            Banner string or None if failed
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        
        try:
            sock.connect((host, port))
            
            # Send probe if provided
            if probe:
                sock.send(probe.encode() if isinstance(probe, str) else probe)
            
            # Receive response
            banner = sock.recv(4096).decode('utf-8', errors='ignore').strip()
            return banner if banner else None
            
        except socket.timeout:
            return None
        except socket.error:
            return None
        except Exception:
            return None
        finally:
            sock.close()
    
    def detect_service(self, host: str, port: int) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        """
        Detect service and version on a given port.
        
        Args:
            host: Target host
            port: Target port
            
        Returns:
            Tuple of (service_name, version, banner)
        """
        port_str = str(port)
        service_name = None
        version = None
        banner = None
        
        # Get service info from port number
        service_info = self.signatures.get('services', {}).get(port_str, {})
        default_service = service_info.get('name')
        probes = service_info.get('probes', [''])
        
        # Try to grab banner with each probe
        for probe in probes:
            banner = self.grab_banner(host, port, probe)
            if banner:
                break
        
        # If no banner, try default probe
        if not banner:
            banner = self.grab_banner(host, port)
        
        # If we got a banner, try to match against patterns
        if banner:
            service_name, version = self._match_banner(banner)
        
        # Use default service name if no match found
        if not service_name and default_service:
            service_name = default_service
        
        # Try to get service name from system (fallback)
        if not service_name:
            try:
                service_name = socket.getservbyport(port)
            except:
                pass
        
        return service_name, version, banner
    
    def _match_banner(self, banner: str) -> Tuple[Optional[str], Optional[str]]:
        """
        Match banner against signature patterns.
        
        Args:
            banner: Banner string to match
            
        Returns:
            Tuple of (service_name, version)
        """
        patterns = self.signatures.get('patterns', [])
        
        for pattern_info in patterns:
            pattern = pattern_info.get('pattern')
            service = pattern_info.get('service')
            version_template = pattern_info.get('version_template')
            
            if not pattern:
                continue
            
            try:
                match = re.search(pattern, banner, re.IGNORECASE | re.MULTILINE)
                if match:
                    # Extract version using template
                    version = None
                    if version_template and match.groups():
                        try:
                            # Replace {0}, {1}, etc. with match groups
                            version = version_template
                            for i, group in enumerate(match.groups()):
                                version = version.replace(f'{{{i}}}', group)
                        except:
                            version = version_template
                    elif version_template:
                        version = version_template
                    
                    return service, version
            except re.error:
                continue
        
        return None, None
    
    def detect_multiple(self, host: str, ports: List[int], verbose: bool = False) -> Dict[int, Tuple]:
        """
        Detect services on multiple ports.
        
        Args:
            host: Target host
            ports: List of port numbers
            verbose: Print progress information
            
        Returns:
            Dictionary mapping port -> (service, version, banner)
        """
        results = {}
        
        for port in ports:
            if verbose:
                print(f"[*] Detecting service on port {port}...")
            
            service, version, banner = self.detect_service(host, port)
            results[port] = (service, version, banner)
        
        return results


def format_service_info(service: Optional[str], version: Optional[str]) -> str:
    """
    Format service and version information for display.
    
    Args:
        service: Service name
        version: Version string
        
    Returns:
        Formatted string
    """
    if service and version:
        return f"{service} ({version})"
    elif service:
        return service
    elif version:
        return version
    else:
        return "unknown"


if __name__ == '__main__':
    # Simple test
    print("Service Detector Module")
    print("=" * 50)
    
    detector = ServiceDetector()
    
    # Test with localhost common ports
    test_host = 'localhost'
    test_ports = [22, 80, 443]
    
    print(f"\nTesting service detection on {test_host}...")
    for port in test_ports:
        try:
            service, version, banner = detector.detect_service(test_host, port)
            print(f"\nPort {port}:")
            print(f"  Service: {service or 'unknown'}")
            print(f"  Version: {version or 'N/A'}")
            if banner:
                print(f"  Banner: {banner[:100]}...")
        except Exception as e:
            print(f"  Error: {e}")
