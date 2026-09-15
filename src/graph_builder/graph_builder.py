"""
graph_builder.py
Neo4j Knowledge Graph Builder for KubeGuardian AI

This module connects to Neo4j and builds a Knowledge Graph
from Kubernetes cluster data (cluster_data.json).
"""

import json
import os
from neo4j import GraphDatabase


class GraphBuilder:
    """Builds and manages the Neo4j Knowledge Graph."""

    def __init__(self, uri="bolt://localhost:7687", user="neo4j", password="kubeguardian"):
        """Initialize the Neo4j connection."""
        self.uri = uri
        self.user = user
        self.password = password

        # Create driver
        self.driver = GraphDatabase.driver(self.uri, auth=(self.user, self.password))

        # Verify connection
        try:
            self.driver.verify_connectivity()
            print("✅ Connected to Neo4j successfully")
        except Exception as e:
            print(f"❌ Failed to connect to Neo4j: {e}")
            raise

        # Data directory
        self.data_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
            "data"
        )

    def close(self):
        """Close the Neo4j driver."""
        self.driver.close()
        print("🔌 Neo4j connection closed")

    def clear_graph(self):
        """Delete all nodes and relationships."""
        with self.driver.session() as session:
            session.run("MATCH (n) DETACH DELETE n")
        print("🧹 Cleared existing graph")

    # ============================================================
    # CREATE NODES
    # ============================================================
    def create_namespace(self, ns):
        with self.driver.session() as session:
            session.run(
                "MERGE (n:Namespace {name: $name}) SET n.status = $status",
                name=ns["name"], status=ns.get("status", "Unknown")
            )

    def create_node(self, node):
        with self.driver.session() as session:
            session.run(
                "MERGE (n:Node {name: $name}) SET n.status = $status",
                name=node["name"], status=node.get("status", "Unknown")
            )

    def create_pod(self, pod):
        with self.driver.session() as session:
            session.run(
                """MERGE (p:Pod {name: $name, namespace: $namespace})
                   SET p.status = $status, p.node_name = $node_name, p.restart_count = $restart_count""",
                name=pod["name"], namespace=pod.get("namespace", "default"),
                status=pod.get("status", "Unknown"), node_name=pod.get("node_name", ""),
                restart_count=pod.get("restart_count", 0)
            )

    def create_deployment(self, deploy):
        with self.driver.session() as session:
            session.run(
                """MERGE (d:Deployment {name: $name, namespace: $namespace})
                   SET d.replicas = $replicas, d.ready_replicas = $ready_replicas""",
                name=deploy["name"], namespace=deploy.get("namespace", "default"),
                replicas=deploy.get("replicas", 0), ready_replicas=deploy.get("ready_replicas", 0)
            )

    def create_service(self, svc):
        with self.driver.session() as session:
            session.run(
                """MERGE (s:Service {name: $name, namespace: $namespace})
                   SET s.type = $type, s.cluster_ip = $cluster_ip""",
                name=svc["name"], namespace=svc.get("namespace", "default"),
                type=svc.get("type", ""), cluster_ip=svc.get("cluster_ip", "")
            )

    def create_configmap(self, cm):
        with self.driver.session() as session:
            session.run(
                "MERGE (c:ConfigMap {name: $name, namespace: $namespace})",
                name=cm["name"], namespace=cm.get("namespace", "default")
            )

    def create_secret(self, secret):
        with self.driver.session() as session:
            session.run(
                "MERGE (s:Secret {name: $name, namespace: $namespace})",
                name=secret["name"], namespace=secret.get("namespace", "default")
            )

    # ============================================================
    # CREATE RELATIONSHIPS
    # ============================================================
    def create_belongs_to(self, pod_name, pod_ns, namespace):
        with self.driver.session() as session:
            session.run(
                """MATCH (p:Pod {name: $pod_name, namespace: $pod_ns})
                   MATCH (n:Namespace {name: $namespace})
                   MERGE (p)-[:BELONGS_TO]->(n)""",
                pod_name=pod_name, pod_ns=pod_ns, namespace=namespace
            )

    def create_runs_on(self, pod_name, pod_ns, node_name):
        with self.driver.session() as session:
            session.run(
                """MATCH (p:Pod {name: $pod_name, namespace: $pod_ns})
                   MATCH (n:Node {name: $node_name})
                   MERGE (p)-[:RUNS_ON]->(n)""",
                pod_name=pod_name, pod_ns=pod_ns, node_name=node_name
            )

    def create_owned_by(self, pod_name, pod_ns, deploy_name, deploy_ns):
        with self.driver.session() as session:
            session.run(
                """MATCH (p:Pod {name: $pod_name, namespace: $pod_ns})
                   MATCH (d:Deployment {name: $deploy_name, namespace: $deploy_ns})
                   MERGE (p)-[:OWNED_BY]->(d)""",
                pod_name=pod_name, pod_ns=pod_ns,
                deploy_name=deploy_name, deploy_ns=deploy_ns
            )

    def create_exposes(self, svc_name, svc_ns, pod_name, pod_ns):
        with self.driver.session() as session:
            session.run(
                """MATCH (s:Service {name: $svc_name, namespace: $svc_ns})
                   MATCH (p:Pod {name: $pod_name, namespace: $pod_ns})
                   MERGE (s)-[:EXPOSES]->(p)""",
                svc_name=svc_name, svc_ns=svc_ns,
                pod_name=pod_name, pod_ns=pod_ns
            )

    # ============================================================
    # BUILD GRAPH
    # ============================================================
    def build_graph(self):
        print("\n" + "=" * 60)
        print("🚀 BUILDING NEO4J KNOWLEDGE GRAPH")
        print("=" * 60)

        # Load cluster data
        data_file = os.path.join(self.data_dir, "cluster_data.json")
        with open(data_file, "r") as f:
            data = json.load(f)

        self.clear_graph()

        # Create Nodes
        print("\n📦 Creating Nodes...")
        for ns in data.get("namespaces", []):
            self.create_namespace(ns)
        print(f"   ✅ {len(data.get('namespaces', []))} Namespace nodes")

        for node in data.get("nodes", []):
            self.create_node(node)
        print(f"   ✅ {len(data.get('nodes', []))} Node nodes")

        for deploy in data.get("deployments", []):
            self.create_deployment(deploy)
        print(f"   ✅ {len(data.get('deployments', []))} Deployment nodes")

        for svc in data.get("services", []):
            self.create_service(svc)
        print(f"   ✅ {len(data.get('services', []))} Service nodes")

        for pod in data.get("pods", []):
            self.create_pod(pod)
        print(f"   ✅ {len(data.get('pods', []))} Pod nodes")

        for cm in data.get("configmaps", []):
            self.create_configmap(cm)
        print(f"   ✅ {len(data.get('configmaps', []))} ConfigMap nodes")

        for secret in data.get("secrets", []):
            self.create_secret(secret)
        print(f"   ✅ {len(data.get('secrets', []))} Secret nodes")

        # Create Relationships
        print("\n🔗 Creating Relationships...")
        count = 0
        for pod in data.get("pods", []):
            ns = pod.get("namespace", "default")
            self.create_belongs_to(pod["name"], ns, ns)
            count += 1
        print(f"   ✅ {count} BELONGS_TO relationships")

        count = 0
        for pod in data.get("pods", []):
            node_name = pod.get("node_name", "")
            if node_name:
                ns = pod.get("namespace", "default")
                self.create_runs_on(pod["name"], ns, node_name)
                count += 1
        print(f"   ✅ {count} RUNS_ON relationships")

        count = 0
        for pod in data.get("pods", []):
            pod_name = pod["name"]
            ns = pod.get("namespace", "default")
            for deploy in data.get("deployments", []):
                if deploy["name"] in pod_name and deploy.get("namespace") == ns:
                    self.create_owned_by(pod_name, ns, deploy["name"], ns)
                    count += 1
                    break
        print(f"   ✅ {count} OWNED_BY relationships")

        count = 0
        for svc in data.get("services", []):
            svc_name = svc["name"]
            svc_ns = svc.get("namespace", "default")
            selector = svc.get("selector", {})
            if selector:
                for pod in data.get("pods", []):
                    if pod.get("namespace") != svc_ns:
                        continue
                    labels = pod.get("labels", {})
                    if all(labels.get(k) == v for k, v in selector.items()):
                        self.create_exposes(svc_name, svc_ns, pod["name"], svc_ns)
                        count += 1
        print(f"   ✅ {count} EXPOSES relationships")

        # Summary
        print("\n" + "=" * 60)
        print("📊 GRAPH SUMMARY")
        print("=" * 60)
        with self.driver.session() as session:
            nodes = session.run("MATCH (n) RETURN count(n) AS count").single()
            print(f"   Total Nodes: {nodes['count']}")
            rels = session.run("MATCH ()-[r]->() RETURN count(r) AS count").single()
            print(f"   Total Relationships: {rels['count']}")

            print("\n   Node Types:")
            result = session.run("MATCH (n) RETURN labels(n)[0] AS label, count(*) AS count ORDER BY label")
            for record in result:
                print(f"      {record['label']}: {record['count']}")

            print("\n   Relationship Types:")
            result = session.run("MATCH ()-[r]->() RETURN type(r) AS type, count(*) AS count ORDER BY type")
            for record in result:
                print(f"      {record['type']}: {record['count']}")

        print("\n" + "=" * 60)
        print("✅ KNOWLEDGE GRAPH BUILD COMPLETE")
        print("=" * 60)


if __name__ == "__main__":
    builder = GraphBuilder()
    builder.build_graph()
    builder.close()