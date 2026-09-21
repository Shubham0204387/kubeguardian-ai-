"""
kubescape_scanner.py
Kubescape Security Scanner for KubeGuardian AI

This module uses Kubescape to scan the Kubernetes cluster
for misconfigurations and security issues.
"""

import subprocess
import json
import os
from datetime import datetime


class KubescapeScanner:
    """Scans Kubernetes cluster using Kubescape."""

    def __init__(self):
        """Initialize the Kubescape scanner."""
        self.data_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            "data"
        )
        os.makedirs(self.data_dir, exist_ok=True)

        # Add Kubescape to PATH
        self.kubescape_path = os.path.expanduser("~/.kubescape/bin/kubescape")

    def run_scan(self):
        """Run Kubescape scan on the cluster."""
        print("\n" + "=" * 60)
        print("🛡️  KUBESCAPE SECURITY SCANNING")
        print("=" * 60)

        try:
            # Run Kubescape scan
            print("\n🔍 Running Kubescape scan...")
            output_file = "/tmp/kubescape_raw.json"

            result = subprocess.run(
                [
                    self.kubescape_path,
                    "scan",
                    "framework",
                    "nsa",
                    "--format", "json",
                    "--output", output_file
                ],
                capture_output=True,
                text=True,
                timeout=300
            )

            if result.returncode == 0 and os.path.exists(output_file):
                print("   ✅ Kubescape scan complete")
                with open(output_file, "r") as f:
                    raw_data = json.load(f)
                return raw_data
            else:
                print(f"   ⚠️  Kubescape error: {result.stderr[:300]}")
                # Try without framework
                print("   🔄 Trying without framework...")
                result = subprocess.run(
                    [
                        self.kubescape_path,
                        "scan",
                        "--format", "json",
                        "--output", output_file
                    ],
                    capture_output=True,
                    text=True,
                    timeout=300
                )
                if result.returncode == 0 and os.path.exists(output_file):
                    print("   ✅ Kubescape scan complete")
                    with open(output_file, "r") as f:
                        raw_data = json.load(f)
                    return raw_data
                return None

        except subprocess.TimeoutExpired:
            print("   ⚠️  Kubescape scan timeout")
            return None
        except FileNotFoundError:
            print(f"   ⚠️  Kubescape not found at {self.kubescape_path}")
            print("   💡 Try: export PATH=$PATH:$HOME/.kubescape/bin")
            return None
        except Exception as e:
            print(f"   ⚠️  Error running Kubescape: {e}")
            return None

    def parse_results(self, raw_data):
        """Parse Kubescape results into a simpler format."""
        issues = []
        if not raw_data:
            return issues

        try:
            # Debug: Print the top-level structure
            print(f"   📋 Raw data keys: {list(raw_data.keys())}")

            # ============================================================
            # STRUCTURE 1: Modern Kubescape (summaryDetails + results)
            # ============================================================
            if "summaryDetails" in raw_data:
                details = raw_data["summaryDetails"]
                print(f"   📋 summaryDetails keys: {list(details.keys()) if isinstance(details, dict) else 'not a dict'}")

                controls = details.get("controls", {})
                if isinstance(controls, dict):
                    for control_id, control_data in controls.items():
                        if isinstance(control_data, dict):
                            status = control_data.get("status", "")
                            if status == "failed":
                                issues.append({
                                    "control_id": control_id,
                                    "name": control_data.get("name", ""),
                                    "severity": control_data.get("severity", ""),
                                    "failed_resources": control_data.get("failedResources", 0),
                                    "description": str(control_data.get("description", ""))[:200]
                                })

            # ============================================================
            # STRUCTURE 2: results array (Kubescape v3+)
            # ============================================================
            if "results" in raw_data and isinstance(raw_data["results"], list):
                print(f"   📋 Found {len(raw_data['results'])} results")
                for result in raw_data["results"]:
                    if isinstance(result, dict):
                        # Controls within result
                        controls = result.get("controls", [])
                        if isinstance(controls, list):
                            for control in controls:
                                if isinstance(control, dict) and control.get("status") == "failed":
                                    issues.append({
                                        "control_id": control.get("controlID", ""),
                                        "name": control.get("name", ""),
                                        "severity": control.get("severity", ""),
                                        "failed_resources": control.get("failedResources", 0),
                                        "description": str(control.get("description", ""))[:200]
                                    })
                        # Direct result
                        elif result.get("status") == "failed":
                            issues.append({
                                "control_id": result.get("controlID", ""),
                                "name": result.get("name", ""),
                                "severity": result.get("severity", ""),
                                "description": str(result.get("description", ""))[:200]
                            })

            # ============================================================
            # STRUCTURE 3: resources array
            # ============================================================
            if "resources" in raw_data and isinstance(raw_data["resources"], list):
                print(f"   📋 Found {len(raw_data['resources'])} resources")
                for resource in raw_data["resources"]:
                    if isinstance(resource, dict):
                        # Resource-level failed controls
                        controls = resource.get("controls", [])
                        if isinstance(controls, list):
                            for control in controls:
                                if isinstance(control, dict) and control.get("status") == "failed":
                                    issues.append({
                                        "resource": resource.get("name", ""),
                                        "namespace": resource.get("namespace", ""),
                                        "control_id": control.get("controlID", ""),
                                        "name": control.get("name", ""),
                                        "severity": control.get("severity", ""),
                                        "description": str(control.get("description", ""))[:200]
                                    })

            # ============================================================
            # STRUCTURE 4: top-level controls
            # ============================================================
            if "controls" in raw_data and isinstance(raw_data["controls"], list):
                print(f"   📋 Found {len(raw_data['controls'])} controls")
                for control in raw_data["controls"]:
                    if isinstance(control, dict) and control.get("status") == "failed":
                        issues.append({
                            "control_id": control.get("controlID", ""),
                            "name": control.get("name", ""),
                            "severity": control.get("severity", ""),
                            "failed_resources": control.get("failedResources", 0),
                            "description": str(control.get("description", ""))[:200]
                        })

            # ============================================================
            # FALLBACK: Save raw data for manual inspection
            # ============================================================
            if not issues:
                print("   ⚠️  No issues parsed. Saving raw data for inspection...")
                raw_file = os.path.join(self.data_dir, "kubescape_raw.json")
                with open(raw_file, "w") as f:
                    json.dump(raw_data, f, indent=2)
                print(f"   💾 Raw data saved to: {raw_file}")

        except Exception as e:
            print(f"   ⚠️  Error parsing Kubescape results: {e}")
            import traceback
            traceback.print_exc()

        return issues

    def scan_and_save(self):
        """Run scan and save results."""
        raw_data = self.run_scan()
        issues = self.parse_results(raw_data)

        report = {
            "scanned_at": datetime.now().isoformat(),
            "total_issues": len(issues),
            "issues": issues
        }

        report_file = os.path.join(self.data_dir, "kubescape_report.json")
        with open(report_file, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n💾 Saved report to: {report_file}")

        print(f"\n📊 KUBESCAPE SCAN SUMMARY:")
        print(f"   Total issues: {len(issues)}")

        # Severity breakdown
        if issues:
            severity_counts = {}
            for issue in issues:
                sev = issue.get("severity", "UNKNOWN")
                severity_counts[sev] = severity_counts.get(sev, 0) + 1
            for sev, count in severity_counts.items():
                print(f"   {sev}: {count}")

        return report


if __name__ == "__main__":
    scanner = KubescapeScanner()
    scanner.scan_and_save()