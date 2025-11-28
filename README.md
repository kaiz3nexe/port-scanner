# Network Port Scanner

A multi-threaded network port scanner that identifies open ports, detects services, and generates comprehensive reports.

## Features

- **TCP Connect Scanning**: Fast, reliable port scanning using socket programming
- **Multi-threaded**: Concurrent scanning of multiple ports (configurable thread count)
- **Service Detection**: Banner grabbing and signature matching for service identification
- **Version Detection**: Identifies service versions when possible
- **Multiple Output Formats**: Text, JSON, and CSV reports
- **Progress Tracking**: Real-time progress indicators during scans
- **Flexible Port Specification**: Single ports, ranges, or lists

## Installation

```bash
# Clone the repository
git clone <repository-url>
cd port-scanner

# Install dependencies
pip install -r requirements.txt
```

## Usage

### Basic Scan
```bash
# Scan common ports on a target
python main.py 192.168.1.1

# Scan specific port
python main.py example.com -p 80

# Scan port range
python main.py 192.168.1.1 -p 1-1000

# Scan multiple ports
python main.py 192.168.1.1 -p 22,80,443,8080
```

### Advanced Options
```bash
# Enable service detection
python main.py 192.168.1.1 -sV

# Adjust concurrent connections
python main.py 192.168.1.1 -c 200

# Set custom timeout
python main.py 192.168.1.1 -t 3

# Fast scan (top 100 ports)
python main.py 192.168.1.1 --fast

# Full scan (all 65535 ports)
python main.py 192.168.1.1 --full
```

### Output Formats
```bash
# JSON output
python main.py 192.168.1.1 -f json -o results.json

# CSV output
python main.py 192.168.1.1 -f csv -o results.csv

# Verbose mode
python main.py 192.168.1.1 -v
```

## Command-Line Options

```
positional arguments:
  target                Target IP address or hostname

optional arguments:
  -h, --help            Show help message
  -p, --ports PORTS     Port specification (default: top 1000)
  -sV, --service-detect Enable service version detection
  -t, --timeout SECONDS Connection timeout (default: 2)
  -c, --concurrent NUM  Concurrent connections (default: 100)
  -f, --format FORMAT   Output format: text|json|csv (default: text)
  -o, --output FILE     Output file (default: stdout)
  -v, --verbose         Verbose output
  -q, --quiet           Minimal output (only open ports)
  --fast                Quick scan (top 100 ports)
  --full                Full scan (all 65535 ports)
```

## Architecture

```
port-scanner/
├── main.py              # CLI entry point
├── scanner.py           # Core scanning engine
├── service_detector.py  # Service detection and fingerprinting
├── reporter.py          # Report generation (text/JSON/CSV)
├── services.json        # Service signature database
├── requirements.txt     # Python dependencies
└── README.md           # Documentation
```

## Legal & Ethical Use

**⚠️ WARNING**: Only scan networks and systems you own or have explicit written permission to test. Unauthorized port scanning may be illegal in your jurisdiction and could violate:
- Computer Fraud and Abuse Act (CFAA) in the United States
- Computer Misuse Act in the United Kingdom
- Similar laws in other countries

**This tool is for:**
- Security auditing of your own systems
- Network administration tasks
- Educational purposes on controlled environments

**Use responsibly and ethically.**

## Examples

### Example 1: Quick Web Server Check
```bash
python main.py example.com -p 80,443 -sV
```

### Example 2: Comprehensive Network Audit
```bash
python main.py 192.168.1.0/24 --full -sV -f json -o network_scan.json
```

### Example 3: Fast Service Discovery
```bash
python main.py 10.0.0.1 --fast -sV -v
```

## Requirements

- Python 3.7+
- See `requirements.txt` for package dependencies

## License

MIT License - See LICENSE file for details

## Contributing

Contributions welcome! Please read CONTRIBUTING.md before submitting PRs.
