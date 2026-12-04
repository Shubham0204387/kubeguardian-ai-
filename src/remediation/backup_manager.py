"""
backup_manager.py
Backup and Rollback Manager for KubeGuardian AI

Saves Kubernetes resource state before fixes.
Restores from backup if a fix fails.
"""

import os
import json
import subprocess
from datetime import datetime


class BackupManager:
    """Manages backups and rollbacks for remediation."""

    def __init__(self):
        self.base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self.backup_dir = os.path.join(self.base_dir, "backups")
        os.makedirs(self.backup_dir, exist_ok=True)

    def _run_kubectl(self, args, timeout=30):
        """Run kubectl command and return stdout."""
        try:
            result = subprocess.run(
                ["kubectl"] + args,
                capture_output=True, text=True, timeout=timeout
            )
            return result.stdout if result.returncode == 0 else result.stderr
        except Exception as e:
            return f"Error: {e}"

    def backup_resource(self, resource_type, resource_name, namespace="default"):
        """Save a resource's YAML to a backup file."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_filename = f"{resource_type}_{resource_name}_{namespace}_{timestamp}.yaml"
        backup_path = os.path.join(self.backup_dir, backup_filename)

        yaml_content = self._run_kubectl([
            "get", resource_type, resource_name,
            "-n", namespace,
            "-o", "yaml"
        ])

        if not yaml_content or "Error" in yaml_content:
            return {"success": False, "error": "Failed to fetch resource"}

        try:
            with open(backup_path, "w") as f:
                f.write(yaml_content)

            return {
                "success": True,
                "backup_file": backup_filename,
                "backup_path": backup_path,
                "timestamp": timestamp,
                "resource": f"{resource_type}/{resource_name}",
                "namespace": namespace
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    def restore_from_backup(self, backup_filename):
        """Restore a resource from a backup file."""
        backup_path = os.path.join(self.backup_dir, backup_filename)

        if not os.path.exists(backup_path):
            return {"success": False, "error": "Backup file not found"}

        # Remove status field (kubectl apply doesn't accept it)
        try:
            with open(backup_path, "r") as f:
                yaml_content = f.read()

            # Use kubectl apply (not replace, to be safer)
            result = subprocess.run(
                ["kubectl", "apply", "-f", "-"],
                input=yaml_content,
                capture_output=True, text=True, timeout=30
            )

            if result.returncode == 0:
                return {
                    "success": True,
                    "message": f"Restored from {backup_filename}",
                    "output": result.stdout
                }
            else:
                return {"success": False, "error": result.stderr}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def list_backups(self):
        """List all backup files."""
        try:
            files = []
            for f in os.listdir(self.backup_dir):
                if f.endswith(".yaml"):
                    path = os.path.join(self.backup_dir, f)
                    files.append({
                        "filename": f,
                        "size": os.path.getsize(path),
                        "created": datetime.fromtimestamp(os.path.getmtime(path)).isoformat()
                    })
            files.sort(key=lambda x: x["created"], reverse=True)
            return files
        except Exception as e:
            return []

    def cleanup_old_backups(self, days=7):
        """Delete backups older than N days."""
        import time
        now = time.time()
        deleted = []
        try:
            for f in os.listdir(self.backup_dir):
                if f.endswith(".yaml"):
                    path = os.path.join(self.backup_dir, f)
                    if os.stat(path).st_mtime < now - (days * 86400):
                        os.remove(path)
                        deleted.append(f)
            return deleted
        except Exception:
            return []