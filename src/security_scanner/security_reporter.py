"""
security_reporter.py
Security Report Generator for KubeGuardian AI

This module combines all security scan results into a single report.
"""

import json
import os
from datetime import datetime


class SecurityReporter:
    """Combines all security reports into one."""

    def __init__(self):
        """Initialize the reporter."""
        self.data_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            "data"
        )

    def load_report(self, filename):
        """Load a JSON report."""
        filepath = os.path.join(self.data_dir, filename)
        if os.path.exists(filepath):
            with open(filepath, "r") as f:
                return json.load(f)
        return None

    def generate_combined_report(self):
        """Generate a combined security report."""
        print("\n" + "=" * 60)
        print("📊 GENERATING COMBINED SECURITY REPORT")
        print("=" * 60)

        # Load all reports
        trivy = self.load_report("trivy_report.json")
        kubescape = self.load_report("kubescape_report.json")
        misconfig = self.load_report("misconfig_report.json")

        # Calculate security score
        total_issues = 0
        critical_issues = 0
        high_issues = 0
        medium_issues = 0
        low_issues = 0

        if trivy:
            for v in trivy.get("vulnerabilities", []):
                total_issues += 1
                sev = v.get("severity", "").upper()
                if sev == "CRITICAL":
                    critical_issues += 1
                elif sev == "HIGH":
                    high_issues += 1
                elif sev == "MEDIUM":
                    medium_issues += 1
                elif sev == "LOW":
                    low_issues += 1

        if kubescape:
            for issue in kubescape.get("issues", []):
                total_issues += 1
                sev = issue.get("severity", "").upper()
                if sev == "CRITICAL":
                    critical_issues += 1
                elif sev == "HIGH":
                    high_issues += 1
                elif sev == "MEDIUM":
                    medium_issues += 1
                elif sev == "LOW":
                    low_issues += 1

        if misconfig:
            for issue in misconfig.get("issues", []):
                total_issues += 1
                sev = issue.get("severity", "").upper()
                if sev == "CRITICAL":
                    critical_issues += 1
                elif sev == "HIGH":
                    high_issues += 1
                elif sev == "MEDIUM":
                    medium_issues += 1
                elif sev == "LOW":
                    low_issues += 1

        # Calculate security score (100 = perfect)
        # Deduct points for each issue
        score = 100
        score -= critical_issues * 10
        score -= high_issues * 5
        score -= medium_issues * 2
        score -= low_issues * 1
        score = max(0, min(100, score))

        combined = {
            "generated_at": datetime.now().isoformat(),
            "security_score": score,
            "summary": {
                "total_issues": total_issues,
                "critical": critical_issues,
                "high": high_issues,
                "medium": medium_issues,
                "low": low_issues
            },
            "trivy": {
                "total_vulnerabilities": trivy.get("total_vulnerabilities", 0) if trivy else 0,
                "images_scanned": trivy.get("total_images", 0) if trivy else 0
            },
            "kubescape": {
                "total_issues": kubescape.get("total_issues", 0) if kubescape else 0
            },
            "misconfig": {
                "total_issues": misconfig.get("total_issues", 0) if misconfig else 0
            },
            "details": {
                "trivy_vulnerabilities": trivy.get("vulnerabilities", []) if trivy else [],
                "kubescape_issues": kubescape.get("issues", []) if kubescape else [],
                "misconfig_issues": misconfig.get("issues", []) if misconfig else []
            }
        }

        # Save combined report
        report_file = os.path.join(self.data_dir, "security_report.json")
        with open(report_file, "w") as f:
            json.dump(combined, f, indent=2)

        print(f"\n💾 Saved combined report to: {report_file}")

        # Print summary
        print("\n" + "=" * 60)
        print("📊 SECURITY REPORT SUMMARY")
        print("=" * 60)
        print(f"\n🔒 Security Score: {score}/100")
        print(f"\n📊 Total Issues: {total_issues}")
        print(f"   🔴 Critical: {critical_issues}")
        print(f"   🟠 High: {high_issues}")
        print(f"   🟡 Medium: {medium_issues}")
        print(f"   🟢 Low: {low_issues}")
        print(f"\n📦 Trivy: {trivy.get('total_vulnerabilities', 0) if trivy else 0} vulnerabilities in {trivy.get('total_images', 0) if trivy else 0} images")
        print(f"🛡️  Kubescape: {kubescape.get('total_issues', 0) if kubescape else 0} issues")
        print(f"🔧 Misconfig: {misconfig.get('total_issues', 0) if misconfig else 0} issues")

        return combined


if __name__ == "__main__":
    reporter = SecurityReporter()
    reporter.generate_combined_report()