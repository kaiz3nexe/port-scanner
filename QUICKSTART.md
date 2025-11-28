# Port Scanner - Quick Start Guide

## Installation

1. **Navigate to project directory:**
```bash
cd /tmp/port-scanner
```

2. **Install dependencies:**
```bash
pip3 install -r requirements.txt
```

Or use the setup script:
```bash
chmod +x setup.sh
./setup.sh
```

## Quick Test

**Run the test suite:**
```bash
python3 test_scanner.py
```

**Run example scripts:**
```bash
python3 examples.py
```

## Basic Usage

**1. Scan localhost (safe for testing):**
```bash
python3 main.py localhost --fast
```

**2. Scan specific ports:**
```bash
python3 main.py localhost -p 22,80,443
```

**3. Scan with service detection:**
```bash
python3 main.py localhost -p 22,80,443 -sV
```

**4. Scan with JSON output:**
```bash
python3 main.py localhost --fast -f json -o scan_results.json
```

**5. Full scan (all ports - takes longer):**
```bash
python3 main.py localhost --full -sV
```

## Common Use Cases

### Web Server Check
```bash
python3 main.py example.com -p 80,443,8080,8443 -sV
```

### Database Port Scan
```bash
python3 main.py database-server.local -p 3306,5432,1433,27017 -sV
```

### Network Range Scan (top 100 ports)
```bash
python3 main.py 192.168.1.1 --fast -v
```

### Export Results to CSV
```bash
python3 main.py target.com -p 1-1000 -f csv -o results.csv
```

## Important Notes

⚠️ **Legal Warning**: Only scan systems you own or have explicit written permission to test!

- Default timeout: 2 seconds per port
- Default threads: 100 concurrent connections
- For faster scans: increase threads with `-c 200`
- For slower/more careful scans: decrease threads with `-c 50`

## Troubleshooting

**Import errors when running tests:**
- Tests use relative imports and should work when run from project directory
- Lint errors about imports can be ignored; they work at runtime

**Connection timeouts:**
- Increase timeout: `-t 5`
- Reduce concurrent connections: `-c 50`

**Permission denied:**
- Make scripts executable: `chmod +x *.py`
- Or run with: `python3 script.py`

## Next Steps

1. Review the code in individual modules:
   - `scanner.py` - Core scanning logic
   - `service_detector.py` - Service identification
   - `reporter.py` - Report generation
   - `main.py` - CLI interface

2. Customize `services.json` to add more service signatures

3. Extend with additional features (see README.md)

## Getting Help

```bash
python3 main.py --help
```
