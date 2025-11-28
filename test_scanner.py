#!/usr/bin/env python3
"""
Simple tests for port scanner functionality.
"""

import sys
import os
import unittest
from unittest.mock import Mock, patch, MagicMock
import socket

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanner import PortScanner, parse_port_spec, ScanResult
from service_detector import ServiceDetector, format_service_info
from reporter import Reporter


class TestPortParsing(unittest.TestCase):
    """Test port specification parsing."""
    
    def test_single_port(self):
        """Test parsing single port."""
        ports = parse_port_spec('80')
        self.assertEqual(ports, [80])
    
    def test_port_range(self):
        """Test parsing port range."""
        ports = parse_port_spec('20-25')
        self.assertEqual(ports, [20, 21, 22, 23, 24, 25])
    
    def test_port_list(self):
        """Test parsing port list."""
        ports = parse_port_spec('22,80,443')
        self.assertEqual(sorted(ports), [22, 80, 443])
    
    def test_mixed_specification(self):
        """Test parsing mixed port specification."""
        ports = parse_port_spec('22,80-82,443')
        self.assertEqual(sorted(ports), [22, 80, 81, 82, 443])
    
    def test_invalid_port_high(self):
        """Test invalid port number (too high)."""
        with self.assertRaises(ValueError):
            parse_port_spec('70000')
    
    def test_invalid_port_low(self):
        """Test invalid port number (too low)."""
        with self.assertRaises(ValueError):
            parse_port_spec('0')
    
    def test_invalid_range(self):
        """Test invalid port range."""
        with self.assertRaises(ValueError):
            parse_port_spec('100-50')  # Start > end


class TestScanResult(unittest.TestCase):
    """Test ScanResult dataclass."""
    
    def test_create_result(self):
        """Test creating scan result."""
        result = ScanResult(port=80, state='open', service='http')
        self.assertEqual(result.port, 80)
        self.assertEqual(result.state, 'open')
        self.assertEqual(result.service, 'http')
    
    def test_result_defaults(self):
        """Test scan result default values."""
        result = ScanResult(port=80, state='closed')
        self.assertIsNone(result.service)
        self.assertIsNone(result.version)
        self.assertIsNone(result.banner)
        self.assertIsNone(result.error)


class TestPortScanner(unittest.TestCase):
    """Test PortScanner class."""
    
    def test_scanner_initialization(self):
        """Test scanner initialization."""
        scanner = PortScanner(
            target='localhost',
            ports=[80, 443],
            timeout=2.0,
            max_workers=10
        )
        self.assertEqual(scanner.target, 'localhost')
        self.assertEqual(scanner.ports, [80, 443])
        self.assertEqual(scanner.timeout, 2.0)
        self.assertEqual(scanner.max_workers, 10)
    
    def test_invalid_hostname(self):
        """Test invalid hostname resolution."""
        with self.assertRaises(ValueError):
            PortScanner(
                target='invalid.hostname.that.does.not.exist.example',
                ports=[80]
            )
    
    def test_localhost_scan(self):
        """Test scanning localhost (should work even with no services)."""
        scanner = PortScanner(
            target='localhost',
            ports=[99999],  # Unlikely to be open
            timeout=1.0,
            max_workers=1
        )
        results = scanner.scan()
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].port, 99999)
        # State should be either closed or error (not open on this random port)
        self.assertIn(results[0].state, ['closed', 'filtered', 'error'])


class TestServiceDetector(unittest.TestCase):
    """Test ServiceDetector class."""
    
    def test_detector_initialization(self):
        """Test service detector initialization."""
        detector = ServiceDetector(timeout=3.0)
        self.assertEqual(detector.timeout, 3.0)
        self.assertIsNotNone(detector.signatures)
    
    def test_format_service_info(self):
        """Test service info formatting."""
        result = format_service_info('ssh', 'OpenSSH 8.2')
        self.assertEqual(result, 'ssh (OpenSSH 8.2)')
        
        result = format_service_info('ssh', None)
        self.assertEqual(result, 'ssh')
        
        result = format_service_info(None, None)
        self.assertEqual(result, 'unknown')
    
    def test_banner_matching_ssh(self):
        """Test SSH banner pattern matching."""
        detector = ServiceDetector()
        service, version = detector._match_banner('SSH-2.0-OpenSSH_8.2p1 Ubuntu')
        self.assertEqual(service, 'ssh')
        self.assertIn('OpenSSH', version)
    
    def test_banner_matching_http(self):
        """Test HTTP banner pattern matching."""
        detector = ServiceDetector()
        banner = 'HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n'
        service, version = detector._match_banner(banner)
        self.assertEqual(service, 'http')
        # Version should be either 'nginx 1.18.0' or generic 'HTTP'
        self.assertIsNotNone(version)


class TestReporter(unittest.TestCase):
    """Test Reporter class."""
    
    def setUp(self):
        """Set up test data."""
        self.sample_results = [
            ScanResult(port=22, state='open', service='ssh', version='OpenSSH 8.2'),
            ScanResult(port=80, state='open', service='http', version='nginx'),
            ScanResult(port=8080, state='closed'),
        ]
        
        self.sample_stats = {
            'target': 'example.com',
            'target_ip': '192.0.2.1',
            'total_ports': 3,
            'scanned_ports': 3,
            'open_ports': 2,
            'closed_ports': 1,
            'filtered_ports': 0,
            'errors': 0,
            'duration': 2.5,
            'scan_rate': 1.2,
            'start_time': '2025-11-28T10:00:00',
            'end_time': '2025-11-28T10:00:02'
        }
    
    def test_reporter_initialization(self):
        """Test reporter initialization."""
        reporter = Reporter(self.sample_results, self.sample_stats)
        self.assertEqual(len(reporter.results), 3)
        self.assertEqual(reporter.statistics['open_ports'], 2)
    
    def test_generate_text_report(self):
        """Test text report generation."""
        reporter = Reporter(self.sample_results, self.sample_stats)
        report = reporter.generate_text()
        
        self.assertIn('example.com', report)
        self.assertIn('22', report)
        self.assertIn('ssh', report)
        self.assertIn('SUMMARY', report)
    
    def test_generate_json_report(self):
        """Test JSON report generation."""
        import json
        reporter = Reporter(self.sample_results, self.sample_stats)
        report_str = reporter.generate_json()
        
        # Should be valid JSON
        report_data = json.loads(report_str)
        self.assertIn('scan_info', report_data)
        self.assertIn('results', report_data)
        self.assertEqual(len(report_data['results']), 3)
    
    def test_generate_csv_report(self):
        """Test CSV report generation."""
        reporter = Reporter(self.sample_results, self.sample_stats)
        report = reporter.generate_csv()
        
        # Should contain header and data
        lines = report.strip().split('\n')
        self.assertGreater(len(lines), 1)  # Header + data rows
        self.assertIn('Port', lines[0])  # Header
        self.assertIn('22', lines[1])  # First data row
    
    def test_quiet_mode(self):
        """Test quiet mode (only open ports)."""
        reporter = Reporter(self.sample_results, self.sample_stats)
        report = reporter.generate_text(quiet=True)
        
        # Should show open ports
        self.assertIn('22', report)
        self.assertIn('80', report)
        # Should not show extensive formatting
        self.assertNotIn('SUMMARY', report)


def run_tests():
    """Run all tests."""
    print("=" * 70)
    print("Running Port Scanner Tests")
    print("=" * 70)
    print()
    
    # Create test suite
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Add test cases
    suite.addTests(loader.loadTestsFromTestCase(TestPortParsing))
    suite.addTests(loader.loadTestsFromTestCase(TestScanResult))
    suite.addTests(loader.loadTestsFromTestCase(TestPortScanner))
    suite.addTests(loader.loadTestsFromTestCase(TestServiceDetector))
    suite.addTests(loader.loadTestsFromTestCase(TestReporter))
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    # Print summary
    print("\n" + "=" * 70)
    print(f"Tests run: {result.testsRun}")
    print(f"Successes: {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    print("=" * 70)
    
    return result.wasSuccessful()


if __name__ == '__main__':
    success = run_tests()
    sys.exit(0 if success else 1)
