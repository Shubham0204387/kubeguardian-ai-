"""
remediation_engine.py
Main Remediation Engine for KubeGuardian AI

Orchestrates the full remediation flow:
  1. Receive issue
  2. Validate issue still exists
  3. Backup current state
  4. Apply fix (with safety checks)
  5. Verify fix worked
  6. Rollback if fix fails
  7. Log everything
"""

import os
import json
import subprocess
from datetime import datetime

import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from remediation.backup_manager import BackupManager
from remediation.validators import Validator
from remediation.fix_rules import get_fix_rule, list_all_rules


class RemediationEngine:
    """Main engine for applying fixes to Kubernetes."""

    def __init__(self):
        self.backup_manager = BackupManager()
        self.validator = Validator()
        self.history_file = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            "data", "remediation_history.json"
        )

    def _run_kubectl(self, args, timeout=30):
        """Run kubectl command."""
        try:
            result = subprocess.run(
                ["kubectl"] + args,
                capture_output=True, text=True, timeout=timeout
            )
            return {
                "success": result.returncode == 0,
                "stdout": result.stdout,
                "stderr": result.stderr
            }
        except Exception as e:
            return {"success": False, "stderr": str(e)}

    def _log_action(self, action_data):
        """Log remediation action to history file."""
        history = []
        if os.path.exists(self.history_file):
            try:
                with open(self.history_file, "r") as f:
                    history = json.load(f)
            except Exception:
                history = []

        history.insert(0, action_data)
        history = history[:200]  # Keep last 200

        os.makedirs(os.path.dirname(self.history_file), exist_ok=True)
        with open(self.history_file, "w") as f:
            json.dump(history, f, indent=2, default=str)

    def get_history(self, limit=50):
        """Get remediation history."""
        if not os.path.exists(self.history_file):
            return []
        try:
            with open(self.history_file, "r") as f:
                history = json.load(f)
            return history[:limit]
        except Exception:
            return []

    def analyze_issue(self, issue_type, pod_name=None, namespace="default"):
        """Analyze an issue and return suggested fix."""
        rule = get_fix_rule(issue_type)

        if not rule:
            return {
                "found": False,
                "message": f"No predefined fix rule for '{issue_type}'",
                "suggestion": "This issue requires manual investigation"
            }

        # Check if issue still exists
        validation = {"exists": True}
        if pod_name:
            validation = self.validator.issue_still_exists(issue_type, pod_name, namespace)

        return {
            "found": True,
            "issue_type": issue_type,
            "description": rule["description"],
            "risk": rule["risk"],
            "requires_approval": rule["requires_approval"],
            "actions": rule["actions"],
            "issue_still_exists": validation.get("exists", True),
            "validation_details": validation
        }

    def apply_fix(self, issue_type, pod_name=None, namespace="default",
                  deployment=None, container=None, dry_run=True):
        """Apply a fix for an issue."""
        result = {
            "remediation_id": f"REM-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            "started_at": datetime.now().isoformat(),
            "issue_type": issue_type,
            "pod_name": pod_name,
            "namespace": namespace,
            "dry_run": dry_run,
            "steps": [],
            "success": False
        }

        # Step 1: Analyze
        analysis = self.analyze_issue(issue_type, pod_name, namespace)
        result["analysis"] = analysis

        if not analysis.get("found"):
            result["error"] = "No fix rule available"
            self._log_action(result)
            return result

        # Step 2: Verify issue still exists
        if pod_name:
            exists_check = self.validator.issue_still_exists(issue_type, pod_name, namespace)
            result["steps"].append({
                "step": "verify_issue_exists",
                "result": exists_check
            })
            if not exists_check.get("exists", False):
                result["error"] = "Issue no longer exists - no fix needed"
                self._log_action(result)
                return result

        # Step 3: Backup before fix
        backup_result = None
        if deployment and not dry_run:
            backup_result = self.backup_manager.backup_resource(
                "deployment", deployment, namespace
            )
            result["steps"].append({
                "step": "backup",
                "result": backup_result
            })

        # Step 4: Apply fix actions
        for action in analysis["actions"]:
            # Format the command with actual values
            cmd_str = action["command"].format(
                namespace=namespace,
                pod=pod_name or "",
                deployment=deployment or "",
                container=container or "",
                new_memory="2Gi",
                service=deployment or "",
                node="minikube"
            )

            # Check safety
            safety = self.validator.check_safety(cmd_str)
            result["steps"].append({
                "step": f"apply_{action['step']}",
                "command": cmd_str,
                "safety_check": safety
            })

            if not safety["safe"]:
                result["steps"][-1]["skipped"] = "Unsafe command blocked"
                continue

            if dry_run:
                result["steps"][-1]["dry_run"] = "Skipped execution (dry run)"
                continue

            # Execute the fix
            exec_result = self._run_kubectl(cmd_str.split()[1:])  # Skip "kubectl"
            result["steps"][-1]["execution"] = exec_result

        # Step 5: Verify fix
        if pod_name and not dry_run:
            verify = self.validator.verify_fix(pod_name, namespace)
            result["steps"].append({
                "step": "verify_fix",
                "result": verify
            })

            if verify.get("healthy"):
                result["success"] = True
            else:
                # Rollback
                if backup_result and backup_result.get("success"):
                    rollback = self.backup_manager.restore_from_backup(
                        backup_result["backup_file"]
                    )
                    result["steps"].append({
                        "step": "rollback",
                        "reason": "Fix did not resolve issue",
                        "result": rollback
                    })
        elif dry_run:
            result["success"] = True  # Dry run considered success

        result["completed_at"] = datetime.now().isoformat()
        self._log_action(result)
        return result

    def list_available_rules(self):
        """List all available fix rules."""
        return list_all_rules()

    def list_backups(self):
        """List all backups."""
        return self.backup_manager.list_backups()


# ============================================================
# TEST
# ============================================================
if __name__ == "__main__":
    print("=" * 60)
    print("🧪 TESTING REMEDIATION ENGINE")
    print("=" * 60)

    engine = RemediationEngine()

    print("\n📋 Available Fix Rules:")
    for rule in engine.list_available_rules():
        print(f"   • {rule['issue_type']} (Risk: {rule['risk']})")

    print("\n🔍 Analyzing ImagePullBackOff issue...")
    analysis = engine.analyze_issue("ImagePullBackOff", "nginx-56c45fd5ff-nbzkl", "demo")
    print(json.dumps(analysis, indent=2, default=str))

    print("\n✅ Test complete!")