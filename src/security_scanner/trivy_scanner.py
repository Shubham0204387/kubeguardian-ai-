"""
trivy_scanner.py
Trivy Security Scanner for KubeGuardian AI

This module uses Trivy to scan container images for vulnerabilities.
"""

import subprocess
import json
import os
from datetime import datetime


class TrivyScanner:
    """Scans container images using Trivy."""

    def __init__(self):
        """Initialize the Trivy scanner."""
        self.data_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            "data"
        )
        os.makedirs(self.data_dir, exist_ok=True)

    def get_all_images(self):
        """Get all container images from the cluster."""
        try:
            result = subprocess.run(
                ["kubectl", "get", "pods", "-A", "-o", "jsonpath={.items[*].spec.containers[*].image}"],
                capture_output=True,
                text=True,
                timeout=30
            )
            if result.returncode == 0:
                images = list(set(result.stdout.strip().split()))
                # Filter out empty strings
                images = [img for img in images if img]
                return images
            else:
                print(f"❌ Error getting images: {result.stderr}")
                return []
        except Exception as e:
            print(f"❌ Error getting images: {e}")
            return []

    def scan_image(self, image):
        """Scan a single image with Trivy."""
        try:
            print(f"   🔍 Scanning: {image}")
            result = subprocess.run(
                ["trivy", "image", "--format", "json", "--quiet", image],
                capture_output=True,
                text=True,
                timeout=300
            )
            if result.returncode == 0:
                return json.loads(result.stdout)
            else:
                print(f"      ⚠️  Trivy returned error: {result.stderr[:200]}")
                return None
        except subprocess.TimeoutExpired:
            print(f"      ⚠️  Timeout scanning {image}")
            return None
        except Exception as e:
            print(f"      ⚠️  Error scanning {image}: {e}")
            return None

    def parse_vulnerabilities(self, scan_result, image):
        """Parse vulnerabilities from Trivy scan result."""
        vulnerabilities = []
        if not scan_result:
            return vulnerabilities

        try:
            for result in scan_result.get("Results", []):
                target = result.get("Target", "")
                for vuln in result.get("Vulnerabilities", []):
                    vulnerabilities.append({
                        "image": image,
                        "target": target,
                        "vulnerability_id": vuln.get("VulnerabilityID", ""),
                        "package": vuln.get("PkgName", ""),
                        "installed_version": vuln.get("InstalledVersion", ""),
                        "fixed_version": vuln.get("FixedVersion", ""),
                        "severity": vuln.get("Severity", ""),
                        "title": vuln.get("Title", ""),
                        "description": vuln.get("Description", "")[:200]
                    })
        except Exception as e:
            print(f"      ⚠️  Error parsing vulnerabilities: {e}")

        return vulnerabilities

    def scan_all_images(self):
        """Scan all images in the cluster."""
        print("\n" + "=" * 60)
        print("🔐 TRIVY SECURITY SCANNING")
        print("=" * 60)

        images = self.get_all_images()
        print(f"\n📦 Found {len(images)} unique images to scan")

        all_vulnerabilities = []
        scan_summary = []

        for image in images:
            result = self.scan_image(image)
            if result:
                vulns = self.parse_vulnerabilities(result, image)
                all_vulnerabilities.extend(vulns)

                # Count by severity
                severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
                for v in vulns:
                    sev = v.get("severity", "UNKNOWN")
                    if sev in severity_counts:
                        severity_counts[sev] += 1

                scan_summary.append({
                    "image": image,
                    "total_vulnerabilities": len(vulns),
                    "critical": severity_counts["CRITICAL"],
                    "high": severity_counts["HIGH"],
                    "medium": severity_counts["MEDIUM"],
                    "low": severity_counts["LOW"]
                })
                print(f"      ✅ Found {len(vulns)} vulnerabilities")

        # Save results
        report = {
            "scanned_at": datetime.now().isoformat(),
            "total_images": len(images),
            "total_vulnerabilities": len(all_vulnerabilities),
            "summary": scan_summary,
            "vulnerabilities": all_vulnerabilities
        }

        report_file = os.path.join(self.data_dir, "trivy_report.json")
        with open(report_file, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n💾 Saved report to: {report_file}")

        # Print summary
        print("\n📊 TRIVY SCAN SUMMARY:")
        print(f"   Images scanned: {len(images)}")
        print(f"   Total vulnerabilities: {len(all_vulnerabilities)}")
        if all_vulnerabilities:
            severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for v in all_vulnerabilities:
                sev = v.get("severity", "")
                if sev in severity_counts:
                    severity_counts[sev] += 1
            print(f"   Critical: {severity_counts['CRITICAL']}")
            print(f"   High: {severity_counts['HIGH']}")
            print(f"   Medium: {severity_counts['MEDIUM']}")
            print(f"   Low: {severity_counts['LOW']}")

        return report


if __name__ == "__main__":
    scanner = TrivyScanner()
    scanner.scan_all_images()