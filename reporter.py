"""
Report generation module for port scan results.
Supports text, JSON, and CSV output formats.
"""

import json
import csv
from typing import List, Dict, Optional, TextIO
from datetime import datetime
from scanner import ScanResult


class Reporter:
    """Generates reports from scan results in various formats."""
    
    def __init__(self, results: List[ScanResult], statistics: Dict):
        """
        Initialize reporter with scan results.
        
        Args:
            results: List of ScanResult objects
            statistics: Scan statistics dictionary
        """
        self.results = results
        self.statistics = statistics
    
    def generate_text(self, file=None, verbose: bool = False, quiet: bool = False) -> str:
        """
        Generate text report.
        
        Args:
            file: File object to write to (default: None, returns string)
            verbose: Include detailed information
            quiet: Show only open ports
            
        Returns:
            Text report as string
        """
        lines = []
        
        if not quiet:
            # Header
            lines.append("=" * 70)
            lines.append("PORT SCAN REPORT")
            lines.append("=" * 70)
            lines.append(f"Target:        {self.statistics['target']} ({self.statistics['target_ip']})")
            lines.append(f"Scan Time:     {self.statistics['start_time']}")
            lines.append(f"Duration:      {self.statistics['duration']:.2f} seconds")
            lines.append(f"Scan Rate:     {self.statistics['scan_rate']:.2f} ports/sec")
            lines.append("=" * 70)
            lines.append("")
        
        # Filter results based on quiet mode
        if quiet:
            display_results = [r for r in self.results if r.state == 'open']
        else:
            display_results = self.results
        
        # Results
        if not quiet:
            lines.append(f"{'PORT':<8} {'STATE':<12} {'SERVICE':<20} {'VERSION':<30}")
            lines.append("-" * 70)
        
        for result in display_results:
            if quiet and result.state != 'open':
                continue
            
            port_str = f"{result.port}/tcp"
            state_str = result.state
            service_str = result.service or ''
            version_str = result.version or ''
            
            if quiet:
                # Minimal output
                if result.service or result.version:
                    lines.append(f"{port_str:<8} {service_str} {version_str}".strip())
                else:
                    lines.append(port_str)
            else:
                lines.append(f"{port_str:<8} {state_str:<12} {service_str:<20} {version_str:<30}")
            
            # Show banner in verbose mode
            if verbose and result.banner:
                banner_preview = result.banner[:100].replace('\n', ' ').replace('\r', '')
                lines.append(f"         Banner: {banner_preview}...")
            
            # Show errors in verbose mode
            if verbose and result.error:
                lines.append(f"         Error: {result.error}")
        
        if not quiet:
            # Summary
            lines.append("")
            lines.append("=" * 70)
            lines.append("SUMMARY")
            lines.append("=" * 70)
            lines.append(f"Total Ports Scanned: {self.statistics['total_ports']}")
            lines.append(f"Open Ports:          {self.statistics['open_ports']}")
            lines.append(f"Closed Ports:        {self.statistics['closed_ports']}")
            lines.append(f"Filtered Ports:      {self.statistics['filtered_ports']}")
            if self.statistics['errors'] > 0:
                lines.append(f"Errors:              {self.statistics['errors']}")
            lines.append("=" * 70)
        
        report = '\n'.join(lines)
        
        if file:
            file.write(report)
        
        return report
    
    def generate_json(self, file=None, indent: int = 2) -> str:
        """
        Generate JSON report.
        
        Args:
            file: File object to write to (default: None, returns string)
            indent: JSON indentation level
            
        Returns:
            JSON report as string
        """
        report_data = {
            'scan_info': self.statistics,
            'results': [
                {
                    'port': r.port,
                    'protocol': 'tcp',
                    'state': r.state,
                    'service': r.service,
                    'version': r.version,
                    'banner': r.banner,
                    'error': r.error
                }
                for r in self.results
            ]
        }
        
        json_str = json.dumps(report_data, indent=indent)
        
        if file:
            file.write(json_str)
        
        return json_str
    
    def generate_csv(self, file=None) -> str:
        """
        Generate CSV report.
        
        Args:
            file: File object to write to (default: None, returns string)
            
        Returns:
            CSV report as string
        """
        import io
        
        output = io.StringIO() if not file else file
        
        writer = csv.writer(output)
        
        # Header
        writer.writerow(['Port', 'Protocol', 'State', 'Service', 'Version', 'Banner', 'Error'])
        
        # Data rows
        for result in self.results:
            writer.writerow([
                result.port,
                'tcp',
                result.state,
                result.service or '',
                result.version or '',
                result.banner[:100] if result.banner else '',
                result.error or ''
            ])
        
        if not file:
            return output.getvalue()
        
        return ''
    
    def generate_html(self, file=None) -> str:
        """
        Generate HTML report.
        
        Args:
            file: File object to write to (default: None, returns string)
            
        Returns:
            HTML report as string
        """
        html_parts = []
        
        # HTML Header
        html_parts.append("""<!DOCTYPE html>
<html>
<head>
    <title>Port Scan Report</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 20px;
            background-color: #f5f5f5;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background-color: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        h1 {
            color: #333;
            border-bottom: 3px solid #4CAF50;
            padding-bottom: 10px;
        }
        .info {
            background-color: #f9f9f9;
            padding: 15px;
            border-radius: 5px;
            margin: 20px 0;
        }
        .info table {
            width: 100%;
        }
        .info td {
            padding: 5px;
        }
        .info td:first-child {
            font-weight: bold;
            width: 150px;
        }
        table.results {
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }
        table.results th {
            background-color: #4CAF50;
            color: white;
            padding: 12px;
            text-align: left;
        }
        table.results td {
            padding: 10px;
            border-bottom: 1px solid #ddd;
        }
        table.results tr:hover {
            background-color: #f5f5f5;
        }
        .state-open {
            color: #4CAF50;
            font-weight: bold;
        }
        .state-closed {
            color: #999;
        }
        .state-filtered {
            color: #FF9800;
        }
        .state-error {
            color: #f44336;
        }
        .summary {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }
        .summary-box {
            background-color: #f9f9f9;
            padding: 20px;
            border-radius: 5px;
            text-align: center;
        }
        .summary-box h3 {
            margin: 0 0 10px 0;
            color: #666;
            font-size: 14px;
        }
        .summary-box .number {
            font-size: 32px;
            font-weight: bold;
            color: #4CAF50;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Port Scan Report</h1>
""")
        
        # Scan Information
        html_parts.append(f"""
        <div class="info">
            <table>
                <tr><td>Target:</td><td>{self.statistics['target']} ({self.statistics['target_ip']})</td></tr>
                <tr><td>Scan Time:</td><td>{self.statistics['start_time']}</td></tr>
                <tr><td>Duration:</td><td>{self.statistics['duration']:.2f} seconds</td></tr>
                <tr><td>Scan Rate:</td><td>{self.statistics['scan_rate']:.2f} ports/sec</td></tr>
            </table>
        </div>
""")
        
        # Summary Statistics
        html_parts.append(f"""
        <h2>Summary</h2>
        <div class="summary">
            <div class="summary-box">
                <h3>Total Ports</h3>
                <div class="number">{self.statistics['total_ports']}</div>
            </div>
            <div class="summary-box">
                <h3>Open Ports</h3>
                <div class="number" style="color: #4CAF50;">{self.statistics['open_ports']}</div>
            </div>
            <div class="summary-box">
                <h3>Closed Ports</h3>
                <div class="number" style="color: #999;">{self.statistics['closed_ports']}</div>
            </div>
            <div class="summary-box">
                <h3>Filtered Ports</h3>
                <div class="number" style="color: #FF9800;">{self.statistics['filtered_ports']}</div>
            </div>
        </div>
""")
        
        # Results Table
        html_parts.append("""
        <h2>Scan Results</h2>
        <table class="results">
            <thead>
                <tr>
                    <th>Port</th>
                    <th>State</th>
                    <th>Service</th>
                    <th>Version</th>
                </tr>
            </thead>
            <tbody>
""")
        
        for result in self.results:
            state_class = f"state-{result.state}"
            html_parts.append(f"""
                <tr>
                    <td>{result.port}/tcp</td>
                    <td class="{state_class}">{result.state}</td>
                    <td>{result.service or '-'}</td>
                    <td>{result.version or '-'}</td>
                </tr>
""")
        
        html_parts.append("""
            </tbody>
        </table>
    </div>
</body>
</html>
""")
        
        html_report = ''.join(html_parts)
        
        if file:
            file.write(html_report)
        
        return html_report


def save_report(report_content: str, output_file: str, format_type: str = 'text'):
    """
    Save report to file.
    
    Args:
        report_content: Report content as string
        output_file: Output file path
        format_type: Report format type
    """
    try:
        with open(output_file, 'w') as f:
            f.write(report_content)
        print(f"[+] Report saved to: {output_file}")
    except Exception as e:
        print(f"[!] Error saving report: {e}")


if __name__ == '__main__':
    # Simple test
    from scanner import ScanResult
    
    print("Reporter Module Test")
    print("=" * 50)
    
    # Create sample results
    sample_results = [
        ScanResult(port=22, state='open', service='ssh', version='OpenSSH 8.2'),
        ScanResult(port=80, state='open', service='http', version='nginx 1.18.0'),
        ScanResult(port=443, state='open', service='https', version='nginx 1.18.0'),
        ScanResult(port=8080, state='closed'),
        ScanResult(port=3389, state='filtered'),
    ]
    
    sample_stats = {
        'target': 'example.com',
        'target_ip': '192.0.2.1',
        'total_ports': 5,
        'scanned_ports': 5,
        'open_ports': 3,
        'closed_ports': 1,
        'filtered_ports': 1,
        'errors': 0,
        'duration': 2.5,
        'scan_rate': 2.0,
        'start_time': datetime.now().isoformat(),
        'end_time': datetime.now().isoformat()
    }
    
    reporter = Reporter(sample_results, sample_stats)
    
    print("\n--- TEXT REPORT ---")
    print(reporter.generate_text())
    
    print("\n--- JSON REPORT (first 500 chars) ---")
    print(reporter.generate_json()[:500] + "...")
