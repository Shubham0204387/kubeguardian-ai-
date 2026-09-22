"""
rca_engine.py
Root Cause Analysis Engine for KubeGuardian AI

This module uses GraphRAG + LLM to perform automated root cause analysis.
"""

import json
import os
import sys
import re
import subprocess
from datetime import datetime
from langchain_community.llms import Ollama
from langchain_core.prompts import PromptTemplate
from langchain_core.output_parsers import JsonOutputParser

# Add the src directory to path so imports work
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rca_engine.graphrag import GraphRAG
from rca_engine.prompt_templates import SYSTEM_PROMPT, RCA_PROMPT


class RCAEngine:
    """Root Cause Analysis Engine using GraphRAG + LLM."""

    def __init__(self):
        """Initialize the RCA engine."""
        print("🚀 Initializing RCA Engine...")

        self.graphrag = GraphRAG()

        print("🤖 Loading LLM (Llama 3.2)...")
        self.llm = Ollama(
            model="llama3.2:3b",
            temperature=0.1,
            num_predict=1024
        )
        print("✅ LLM loaded")

        self.data_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            "data"
        )
        os.makedirs(self.data_dir, exist_ok=True)

    def close(self):
        """Close connections."""
        self.graphrag.close()

    def get_pod_logs(self, pod_name, namespace, lines=50):
        """Fetch the last N lines of pod logs."""
        try:
            result = subprocess.run(
                ["kubectl", "logs", pod_name, "-n", namespace, "--tail", str(lines)],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode == 0:
                return result.stdout
            return f"Could not fetch logs: {result.stderr}"
        except Exception as e:
            return f"Error fetching logs: {e}"

    def get_pod_events(self, pod_name, namespace):
        """Fetch events related to a pod."""
        try:
            result = subprocess.run(
                ["kubectl", "get", "events", "-n", namespace,
                 "--field-selector", f"involvedObject.name={pod_name}",
                 "-o", "json"],
                capture_output=True, text=True, timeout=30
            )
            if result.returncode == 0:
                data = json.loads(result.stdout)
                events = []
                for item in data.get("items", []):
                    events.append(f"[{item.get('type', '')}] {item.get('reason', '')}: {item.get('message', '')}")
                return "\n".join(events) if events else "No events found"
            return "Could not fetch events"
        except Exception as e:
            return f"Error fetching events: {e}"

    def load_prometheus_metrics(self, pod_name):
        """Load Prometheus metrics from JSON file."""
        try:
            metrics_file = os.path.join(self.data_dir, "prometheus_metrics.json")
            if os.path.exists(metrics_file):
                with open(metrics_file, "r") as f:
                    metrics = json.load(f)
                pod_metrics = []
                for metric_name, values in metrics.items():
                    for value in values:
                        if isinstance(value, dict):
                            metric_labels = value.get("metric", {})
                            if metric_labels.get("pod") == pod_name:
                                pod_metrics.append(f"{metric_name}: {value.get('value', ['', ''])[1]}")
                return "\n".join(pod_metrics) if pod_metrics else "No metrics found for this pod"
            return "Prometheus metrics file not found"
        except Exception as e:
            return f"Error loading metrics: {e}"

    def load_security_findings(self, pod_name):
        """Load security findings related to a pod."""
        try:
            report_file = os.path.join(self.data_dir, "security_report.json")
            if os.path.exists(report_file):
                with open(report_file, "r") as f:
                    report = json.load(f)
                findings = []
                for issue in report.get("details", {}).get("misconfig_issues", []):
                    if issue.get("pod") == pod_name:
                        findings.append(f"[{issue.get('severity', '')}] {issue.get('message', '')}")
                return "\n".join(findings) if findings else "No security findings for this pod"
            return "Security report not found"
        except Exception as e:
            return f"Error loading security findings: {e}"

    def parse_llm_response(self, response):
        """Parse LLM response into structured analysis."""
        analysis = None

        # Method 1: Find JSON between first { and last }
        try:
            json_start = response.find("{")
            json_end = response.rfind("}") + 1
            if json_start >= 0 and json_end > json_start:
                json_str = response[json_start:json_end]
                json_str = json_str.replace("\\n", "\n")
                analysis = json.loads(json_str)
                print("   ✅ Method 1: Parsed JSON successfully")
        except Exception as e:
            print(f"   ⚠️  Method 1 failed: {e}")

        # Method 2: Regex-based extraction
        if analysis is None:
            try:
                json_pattern = r'\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}'
                matches = re.findall(json_pattern, response, re.DOTALL)
                for match in matches:
                    try:
                        analysis = json.loads(match)
                        print("   ✅ Method 2: Parsed JSON via regex")
                        break
                    except json.JSONDecodeError:
                        continue
            except Exception as e:
                print(f"   ⚠️  Method 2 failed: {e}")

        # Method 3: Fallback
        if analysis is None:
            print("   ⚠️  Could not parse JSON. Using raw response.")
            analysis = {
                "root_cause": "LLM returned non-JSON response",
                "explanation": response,
                "evidence": [],
                "confidence": 50,
                "severity": "MEDIUM",
                "remediation": {
                    "immediate_fix": "Manual review required",
                    "long_term_fix": "Manual review required"
                },
                "related_resources": []
            }

        # Ensure all fields exist
        defaults = {
            "root_cause": "Unknown",
            "explanation": response,
            "confidence": 50,
            "evidence": [],
            "severity": "MEDIUM",
            "remediation": {},
            "related_resources": []
        }
        for key, default in defaults.items():
            if key not in analysis:
                analysis[key] = default

        return analysis

    def analyze_pod(self, pod_name, namespace):
        """Perform root cause analysis for a specific pod."""
        print("\n" + "=" * 60)
        print(f"🔍 ANALYZING POD: {pod_name} (namespace: {namespace})")
        print("=" * 60)

        print("\n📊 Step 1: Querying Knowledge Graph...")
        context = self.graphrag.get_full_context(pod_name, namespace)
        graph_context = self.graphrag.format_context_for_llm(context)
        print("   ✅ Graph context retrieved")

        print("\n📝 Step 2: Fetching pod logs...")
        pod_logs = self.get_pod_logs(pod_name, namespace)
        print(f"   ✅ Logs fetched ({len(pod_logs)} chars)")

        print("\n📅 Step 3: Fetching Kubernetes events...")
        events = self.get_pod_events(pod_name, namespace)
        print(f"   ✅ Events fetched")

        print("\n📈 Step 4: Loading Prometheus metrics...")
        prometheus_metrics = self.load_prometheus_metrics(pod_name)
        print(f"   ✅ Metrics loaded")

        print("\n🔐 Step 5: Loading security findings...")
        security_findings = self.load_security_findings(pod_name)
        print(f"   ✅ Security findings loaded")

        print("\n🤖 Step 6: Building RCA prompt...")
        pod_info = context.get("pod", {})
        prompt = RCA_PROMPT.format(
            incident_id=f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            detected_at=datetime.now().isoformat(),
            pod_name=pod_name,
            namespace=namespace,
            pod_status=pod_info.get("pod_status", "Unknown"),
            restart_count=pod_info.get("restart_count", 0),
            pod_logs=pod_logs[:2000],
            events=events[:1000],
            graph_context=graph_context[:1500],
            prometheus_metrics=prometheus_metrics[:500],
            security_findings=security_findings[:500]
        )

        print("\n🧠 Step 7: Calling LLM for analysis...")
        full_prompt = f"{SYSTEM_PROMPT}\n\n{prompt}"

        try:
            response = self.llm.invoke(full_prompt)
            print("   ✅ LLM response received")

            analysis = self.parse_llm_response(response)

        except Exception as e:
            print(f"   ❌ LLM error: {e}")
            analysis = {
                "root_cause": "LLM analysis failed",
                "explanation": str(e),
                "confidence": 0,
                "evidence": [],
                "severity": "UNKNOWN",
                "remediation": {},
                "related_resources": []
            }

        # Add metadata
        analysis["incident_id"] = f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}"
        analysis["pod_name"] = pod_name
        analysis["namespace"] = namespace
        analysis["analyzed_at"] = datetime.now().isoformat()

        report_file = os.path.join(self.data_dir, f"rca_{pod_name}.json")
        with open(report_file, "w") as f:
            json.dump(analysis, f, indent=2)
        print(f"\n💾 Report saved to: {report_file}")

        return analysis

    def analyze_all_failing_pods(self):
        """Analyze all pods that are not running."""
        failing = self.graphrag.get_failing_pods()
        if not failing:
            print("\n✅ No failing pods found. Cluster is healthy!")
            return []
        print(f"\n🔴 Found {len(failing)} failing pods. Analyzing each...")
        results = []
        for pod in failing:
            result = self.analyze_pod(pod["name"], pod["namespace"])
            results.append(result)
        return results


if __name__ == "__main__":
    print("=" * 60)
    print("🧪 TESTING RCA ENGINE")
    print("=" * 60)

    engine = RCAEngine()

    # Test on a specific pod
    result = engine.analyze_pod("nginx-56c45fd5ff-nbzkl", "demo")

    print("\n" + "=" * 60)
    print("📊 RCA RESULT")
    print("=" * 60)
    print(json.dumps(result, indent=2))

    engine.close()
    print("\n✅ RCA Engine test complete!")