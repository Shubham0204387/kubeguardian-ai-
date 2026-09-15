"""
collector.py
Data Collector for KubeGuardian AI

This module collects all Kubernetes data and saves it to JSON.
It also fetches Prometheus metrics.
"""

import json
import os
import sys
from datetime import datetime
import requests

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from data_collector.k8s_connector import K8sConnector


class DataCollector:
    """Collects Kubernetes data and Prometheus metrics."""

    def __init__(self):
        """Initialize the data collector."""
        self.k8s = K8sConnector()
        self.prometheus_url = "http://localhost:9090"

        # Create data directory if it doesn't exist
        self.data_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            "data"
        )
        os.makedirs(self.data_dir, exist_ok=True)

    # ============================================================
    # PROMETHEUS METRICS
    # ============================================================
    def query_prometheus(self, query):
        """Query Prometheus for a specific metric."""
        try:
            response = requests.get(
                f"{self.prometheus_url}/api/v1/query",
                params={"query": query},
                timeout=10
            )
            if response.status_code == 200:
                return response.json()
            else:
                print(f"   ⚠️  Prometheus returned status {response.status_code}")
                return None
        except Exception as e:
            print(f"   ❌ Error querying Prometheus: {e}")
            return None

    def get_prometheus_metrics(self):
        """Fetch key metrics from Prometheus."""
        print("\n📊 Fetching Prometheus metrics...")

        metrics = {}

        # Pod-level metrics
        queries = {
            "pod_cpu_usage": 'sum(rate(container_cpu_usage_seconds_total{container!=""}[5m])) by (pod, namespace)',
            "pod_memory_usage": 'sum(container_memory_working_set_bytes{container!=""}) by (pod, namespace)',
            "pod_restarts": 'kube_pod_container_status_restarts_total',
            "pod_status": 'kube_pod_status_phase',
            "node_cpu_usage": 'sum(rate(node_cpu_seconds_total{mode!="idle"}[5m])) by (instance)',
            "node_memory_usage": 'node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes',
            "container_count": 'count(container_last_seen) by (pod, namespace)',
        }

        for name, query in queries.items():
            print(f"   🔍 Querying {name}...")
            result = self.query_prometheus(query)
            if result and result.get("status") == "success":
                metrics[name] = result["data"]["result"]
                print(f"      ✅ Found {len(result['data']['result'])} results")
            else:
                metrics[name] = []
                print(f"      ⚠️  No results")

        return metrics

    # ============================================================
    # SAVE DATA
    # ============================================================
    def save_to_json(self, data, filename):
        """Save data to a JSON file."""
        filepath = os.path.join(self.data_dir, filename)
        with open(filepath, "w") as f:
            json.dump(data, f, indent=2, default=str)
        print(f"   💾 Saved to {filepath}")
        return filepath

    # ============================================================
    # MAIN COLLECTION
    # ============================================================
    def collect_all(self):
        """Collect all data and save to JSON files."""
        print("\n" + "=" * 60)
        print("🚀 KUBEGUARDIAN AI - DATA COLLECTION")
        print("=" * 60)
        print(f"⏰ Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

        # Step 1: Collect Kubernetes data
        k8s_data = self.k8s.get_all_data()

        # Save Kubernetes data
        print("\n💾 Saving Kubernetes data...")
        self.save_to_json(k8s_data, "cluster_data.json")

        # Step 2: Collect Prometheus metrics
        prometheus_data = self.get_prometheus_metrics()

        # Save Prometheus data
        print("\n💾 Saving Prometheus data...")
        self.save_to_json(prometheus_data, "prometheus_metrics.json")

        # Step 3: Create summary
        summary = {
            "collected_at": datetime.now().isoformat(),
            "kubernetes": {
                "namespaces": len(k8s_data.get("namespaces", [])),
                "nodes": len(k8s_data.get("nodes", [])),
                "pods": len(k8s_data.get("pods", [])),
                "deployments": len(k8s_data.get("deployments", [])),
                "services": len(k8s_data.get("services", [])),
                "pvcs": len(k8s_data.get("pvcs", [])),
                "pvs": len(k8s_data.get("pvs", [])),
                "configmaps": len(k8s_data.get("configmaps", [])),
                "secrets": len(k8s_data.get("secrets", [])),
                "events": len(k8s_data.get("events", []))
            },
            "prometheus": {
                metric: len(values) for metric, values in prometheus_data.items()
            }
        }

        self.save_to_json(summary, "collection_summary.json")

        print("\n" + "=" * 60)
        print("✅ DATA COLLECTION COMPLETE")
        print("=" * 60)
        print(f"⏰ Finished at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"\n📁 Data saved in: {self.data_dir}/")
        print(f"   - cluster_data.json")
        print(f"   - prometheus_metrics.json")
        print(f"   - collection_summary.json")

        return summary


# ============================================================
# MAIN
# ============================================================
if __name__ == "__main__":
    collector = DataCollector()
    summary = collector.collect_all()

    print("\n📊 FINAL SUMMARY:")
    print(json.dumps(summary, indent=2))