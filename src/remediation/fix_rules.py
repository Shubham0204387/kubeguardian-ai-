"""
fix_rules.py
Predefined Safe Fix Rules for KubeGuardian AI

Each rule contains:
  - match: how to identify the issue
  - validate: check if issue still exists
  - fix: command to apply
  - rollback: command to undo (if needed)
  - risk: LOW, MEDIUM, HIGH
  - requires_approval: bool
"""


FIX_RULES = {
    "ImagePullBackOff": {
        "description": "Pod stuck in ImagePullBackOff due to missing imagePullSecret",
        "risk": "LOW",
        "requires_approval": False,
        "actions": [
            {
                "step": "Create imagePullSecret",
                "command": "kubectl create secret docker-registry regcred --docker-server=docker.io --docker-username=USER --docker-password=PASS --namespace={namespace} --dry-run=client -o yaml | kubectl apply -f -",
                "safe": True
            },
            {
                "step": "Restart deployment",
                "command": "kubectl rollout restart deployment/{deployment} -n {namespace}",
                "safe": True
            }
        ]
    },

    "OOMKilled": {
        "description": "Container killed for exceeding memory limit",
        "risk": "LOW",
        "requires_approval": False,
        "actions": [
            {
                "step": "Increase memory limit by 50%",
                "command": "kubectl patch deployment {deployment} -n {namespace} -p '{\"spec\":{\"template\":{\"spec\":{\"containers\":[{\"name\":\"{container}\",\"resources\":{\"limits\":{\"memory\":\"{new_memory}\"}}}]}}}}'",
                "safe": True
            }
        ]
    },

    "CrashLoopBackOff": {
        "description": "Pod restarting repeatedly",
        "risk": "MEDIUM",
        "requires_approval": True,
        "actions": [
            {
                "step": "Rollback to previous version",
                "command": "kubectl rollout undo deployment/{deployment} -n {namespace}",
                "safe": True
            }
        ]
    },

    "PVC Pending": {
        "description": "PersistentVolumeClaim stuck in Pending state",
        "risk": "MEDIUM",
        "requires_approval": True,
        "actions": [
            {
                "step": "Check StorageClass exists",
                "command": "kubectl get storageclass",
                "safe": True,
                "type": "check"
            },
            {
                "step": "Create missing StorageClass",
                "command": "kubectl apply -f -",
                "safe": False,
                "requires_manual_edit": True
            }
        ]
    },

    "DeploymentRolloutStuck": {
        "description": "Deployment rollout is stuck and new pods aren't starting",
        "risk": "MEDIUM",
        "requires_approval": True,
        "actions": [
            {
                "step": "Rollback to previous stable revision",
                "command": "kubectl rollout undo deployment/{deployment} -n {namespace}",
                "safe": True
            }
        ]
    },

    "HighRestartCount": {
        "description": "Pod has restarted more than 5 times",
        "risk": "LOW",
        "requires_approval": False,
        "actions": [
            {
                "step": "Delete the problematic pod to force recreation",
                "command": "kubectl delete pod {pod} -n {namespace}",
                "safe": True
            }
        ]
    },

    "ServiceEndpointEmpty": {
        "description": "Service has no endpoints, likely a label selector mismatch",
        "risk": "MEDIUM",
        "requires_approval": True,
        "actions": [
            {
                "step": "Show service selector and pod labels",
                "command": "kubectl describe svc {service} -n {namespace}",
                "safe": True,
                "type": "check"
            }
        ]
    },

    "NodeNotReady": {
        "description": "Node is in NotReady state",
        "risk": "HIGH",
        "requires_approval": True,
        "actions": [
            {
                "step": "Cordon node to stop new pods",
                "command": "kubectl cordon {node}",
                "safe": True
            },
            {
                "step": "Drain node to move existing pods",
                "command": "kubectl drain {node} --ignore-daemonsets --delete-emptydir-data --force",
                "safe": False,
                "requires_manual_edit": True
            }
        ]
    }
}


def get_fix_rule(issue_type):
    """Get fix rule by issue type."""
    for key, rule in FIX_RULES.items():
        if key.lower() in issue_type.lower() or issue_type.lower() in key.lower():
            return rule
    return None


def list_all_rules():
    """List all available fix rules."""
    return [
        {
            "issue_type": key,
            "description": rule["description"],
            "risk": rule["risk"],
            "requires_approval": rule["requires_approval"],
            "action_count": len(rule["actions"])
        }
        for key, rule in FIX_RULES.items()
    ]