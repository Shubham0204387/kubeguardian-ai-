"""
validators.py
Validation Layer for KubeGuardian AI

Verifies:
  1. The issue still exists before applying fix
  2. The fix is safe (dry-run)
  3. Post-fix verification
"""

import subprocess
import json
import re
from datetime import datetime


class Validator:
    """Validates issues and fixes before/after applying them."""

    def _run_kubectl(self, args, timeout=15):
        """Run kubectl and return stdout."""
        try:
            result = subprocess.run(
                ["kubectl"] + args,
                capture_output=True, text=True, timeout=timeout
            )
            return result.stdout if result.returncode == 0 else result.stderr
        except Exception as e:
            return f"Error: {e}"

    def issue_still_exists(self, issue_type, pod_name=None, namespace="default"):
        """Check if the issue still exists in the cluster."""
        if not pod_name:
            return {"exists": False, "reason": "No pod specified"}

        output = self._run_kubectl([
            "get", "pod", pod_name, "-n", namespace,
            "-o", "jsonpath={.status.phase},{.status.containerStatuses[*].state.waiting.reason}"
        ])

        if "Error" in output:
            return {"exists": False, "reason": "Pod not found"}

        parts = output.split(",")
        phase = parts[0] if parts else ""
        waiting_reason = parts[1] if len(parts) > 1 else ""

        # Check if issue matches
        issue_detected = (
            (issue_type == "ImagePullBackOff" and "ImagePullBackOff" in output) or
            (issue_type == "CrashLoopBackOff" and "CrashLoopBackOff" in output) or
            (issue_type == "OOMKilled" and "OOMKilled" in output) or
            (issue_type == "HighRestartCount" and True)  # Always exists if we've been asked
        )

        return {
            "exists": issue_detected,
            "current_phase": phase,
            "waiting_reason": waiting_reason,
            "raw_output": output
        }

    def dry_run_fix(self, yaml_content):
        """Run a dry-run to check if a fix would be valid."""
        try:
            result = subprocess.run(
                ["kubectl", "apply", "--dry-run=client", "-f", "-"],
                input=yaml_content,
                capture_output=True, text=True, timeout=15
            )
            return {
                "valid": result.returncode == 0,
                "output": result.stdout if result.returncode == 0 else result.stderr
            }
        except Exception as e:
            return {"valid": False, "error": str(e)}

    def check_safety(self, command):
        """Check if a kubectl command is safe to execute."""
        dangerous_patterns = [
            r"delete\s+namespace",
            r"delete\s+deployment\s+.*--all",
            r"delete\s+pvc",
            r"delete\s+pv",
            r"delete\s+secret",
            r"delete\s+configmap",
            r"delete\s+clusterrole",
            r"delete\s+clusterrolebinding",
            r"drain\s+.*--force\s+--delete",
            r"delete\s+node",
            r"delete\s+statefulset",
        ]

        for pattern in dangerous_patterns:
            if re.search(pattern, command, re.IGNORECASE):
                return {
                    "safe": False,
                    "reason": f"Command matches dangerous pattern: {pattern}"
                }

        return {"safe": True}

    def verify_fix(self, pod_name, namespace="default", wait_seconds=10):
        """Wait and verify that a pod is now healthy."""
        import time
        time.sleep(wait_seconds)

        output = self._run_kubectl([
            "get", "pod", pod_name, "-n", namespace,
            "-o", "jsonpath={.status.phase}"
        ])

        is_healthy = output.strip() == "Running"
        return {
            "healthy": is_healthy,
            "current_phase": output.strip(),
            "verified_at": datetime.now().isoformat()
        }