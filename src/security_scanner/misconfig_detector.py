"""
misconfig_detector.py
Misconfiguration Detector for KubeGuardian AI

This module detects common Kubernetes misconfigurations:
- Privileged containers
- Missing resource limits
- Weak RBAC policies
- Exposed secrets
- Dangerous security configurations
"""

import subprocess
import json
import os
from datetime import datetime


class MisconfigDetector:
    """Detects Kubernetes misconfigurations."""

    def __init__(self):
        """Initialize the detector."""
        self.data_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            "data"
        )
        os.makedirs(self.data_dir, exist_ok=True)

    def run_kubectl(self, args):
        """Run a kubectl command and return JSON."""
        try:
            result = subprocess.run(
                ["kubectl"] + args + ["-o", "json"],
                capture_output=True,
                text=True,
                timeout=60
            )
            if result.returncode == 0:
                return json.loads(result.stdout)
            else:
                return None
        except Exception as e:
            print(f"   ⚠️  Error running kubectl: {e}")
            return None

    def detect_privileged_containers(self):
        """Detect pods with privileged containers."""
        print("\n🔍 Detecting privileged containers...")
        issues = []
        data = self.run_kubectl(["get", "pods", "-A"])

        if data:
            for pod in data.get("items", []):
                pod_name = pod["metadata"]["name"]
                namespace = pod["metadata"]["namespace"]
                for container in pod["spec"].get("containers", []):
                    security_context = container.get("securityContext", {})
                    if security_context.get("privileged", False):
                        issues.append({
                            "type": "PrivilegedContainer",
                            "severity": "HIGH",
                            "pod": pod_name,
                            "namespace": namespace,
                            "container": container["name"],
                            "message": f"Container {container['name']} is running in privileged mode"
                        })

        print(f"   ✅ Found {len(issues)} privileged containers")
        return issues

    def detect_missing_resource_limits(self):
        """Detect pods without resource limits."""
        print("\n🔍 Detecting missing resource limits...")
        issues = []
        data = self.run_kubectl(["get", "pods", "-A"])

        if data:
            for pod in data.get("items", []):
                pod_name = pod["metadata"]["name"]
                namespace = pod["metadata"]["namespace"]
                for container in pod["spec"].get("containers", []):
                    resources = container.get("resources", {})
                    limits = resources.get("limits", {})
                    if not limits or "memory" not in limits or "cpu" not in limits:
                        issues.append({
                            "type": "MissingResourceLimits",
                            "severity": "MEDIUM",
                            "pod": pod_name,
                            "namespace": namespace,
                            "container": container["name"],
                            "message": f"Container {container['name']} has no CPU/memory limits"
                        })

        print(f"   ✅ Found {len(issues)} containers without resource limits")
        return issues

    def detect_weak_rbac(self):
        """Detect overly permissive RBAC policies."""
        print("\n🔍 Detecting weak RBAC policies...")
        issues = []
        data = self.run_kubectl(["get", "clusterroles"])

        if data:
            for role in data.get("items", []):
                role_name = role["metadata"]["name"]
                # Skip system roles
                if role_name.startswith("system:"):
                    continue
                for rule in role.get("rules", []):
                    verbs = rule.get("verbs", [])
                    resources = rule.get("resources", [])
                    if "*" in verbs or "*" in resources:
                        issues.append({
                            "type": "WeakRBAC",
                            "severity": "HIGH",
                            "role": role_name,
                            "message": f"ClusterRole {role_name} has wildcard permissions"
                        })
                        break

        print(f"   ✅ Found {len(issues)} weak RBAC policies")
        return issues

    def detect_exposed_secrets(self):
        """Detect secrets exposed in environment variables."""
        print("\n🔍 Detecting exposed secrets...")
        issues = []
        data = self.run_kubectl(["get", "pods", "-A"])

        if data:
            for pod in data.get("items", []):
                pod_name = pod["metadata"]["name"]
                namespace = pod["metadata"]["namespace"]
                for container in pod["spec"].get("containers", []):
                    for env in container.get("env", []):
                        if env.get("valueFrom", {}).get("secretKeyRef"):
                            issues.append({
                                "type": "SecretInEnv",
                                "severity": "LOW",
                                "pod": pod_name,
                                "namespace": namespace,
                                "container": container["name"],
                                "secret": env["valueFrom"]["secretKeyRef"].get("name", ""),
                                "message": f"Secret {env['valueFrom']['secretKeyRef'].get('name')} is exposed as env var"
                            })

        print(f"   ✅ Found {len(issues)} exposed secrets")
        return issues

    def detect_all(self):
        """Run all detection methods."""
        print("\n" + "=" * 60)
        print("🔍 MISCONFIGURATION DETECTION")
        print("=" * 60)

        all_issues = []

        all_issues.extend(self.detect_privileged_containers())
        all_issues.extend(self.detect_missing_resource_limits())
        all_issues.extend(self.detect_weak_rbac())
        all_issues.extend(self.detect_exposed_secrets())

        # Save report
        report = {
            "scanned_at": datetime.now().isoformat(),
            "total_issues": len(all_issues),
            "issues": all_issues
        }

        report_file = os.path.join(self.data_dir, "misconfig_report.json")
        with open(report_file, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n💾 Saved report to: {report_file}")

        print(f"\n📊 MISCONFIGURATION SUMMARY:")
        print(f"   Total issues: {len(all_issues)}")
        severity_counts = {}
        for issue in all_issues:
            sev = issue.get("severity", "UNKNOWN")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
        for sev, count in severity_counts.items():
            print(f"   {sev}: {count}")

        return report


if __name__ == "__main__":
    detector = MisconfigDetector()
    detector.detect_all()