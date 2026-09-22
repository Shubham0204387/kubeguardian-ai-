"""
graphrag.py
GraphRAG Module for KubeGuardian AI

This module implements Graph-based Retrieval-Augmented Generation (GraphRAG).
It queries the Neo4j Knowledge Graph to provide context to the LLM.
"""

import os
from neo4j import GraphDatabase


class GraphRAG:
    """GraphRAG - Retrieves context from Neo4j Knowledge Graph."""

    def __init__(self, uri="bolt://localhost:7687", user="neo4j", password="kubeguardian"):
        """Initialize the Neo4j connection."""
        self.driver = GraphDatabase.driver(uri, auth=(user, password))
        try:
            self.driver.verify_connectivity()
            print("✅ GraphRAG connected to Neo4j")
        except Exception as e:
            print(f"❌ GraphRAG failed to connect: {e}")
            raise

    def close(self):
        """Close the Neo4j connection."""
        self.driver.close()

    # ============================================================
    # POD CONTEXT
    # ============================================================
    def get_pod_context(self, pod_name, namespace):
        """Get complete context for a pod from the Knowledge Graph."""
        with self.driver.session() as session:
            query = """
            MATCH (p:Pod {name: $pod_name, namespace: $namespace})
            OPTIONAL MATCH (p)-[:RUNS_ON]->(n:Node)
            OPTIONAL MATCH (p)-[:BELONGS_TO]->(ns:Namespace)
            OPTIONAL MATCH (p)-[:OWNED_BY]->(d:Deployment)
            OPTIONAL MATCH (s:Service)-[:EXPOSES]->(p)
            RETURN p.name AS pod_name,
                   p.status AS pod_status,
                   p.restart_count AS restart_count,
                   n.name AS node_name,
                   n.status AS node_status,
                   ns.name AS namespace,
                   d.name AS deployment_name,
                   collect(DISTINCT s.name) AS services
            """
            result = session.run(query, pod_name=pod_name, namespace=namespace)
            record = result.single()
            if record:
                return dict(record)
            return {}

    # ============================================================
    # DEPENDENCY CHAIN
    # ============================================================
    def get_dependency_chain(self, pod_name, namespace):
        """Get the complete dependency chain for a pod."""
        with self.driver.session() as session:
            query = """
            MATCH (p:Pod {name: $pod_name, namespace: $namespace})
            OPTIONAL MATCH (p)-[r1]->(direct)
            OPTIONAL MATCH (direct)-[r2]->(indirect)
            RETURN p.name AS pod,
                   type(r1) AS rel1, labels(direct)[0] AS direct_type, direct.name AS direct_name,
                   type(r2) AS rel2, labels(indirect)[0] AS indirect_type, indirect.name AS indirect_name
            LIMIT 50
            """
            result = session.run(query, pod_name=pod_name, namespace=namespace)
            chain = []
            for record in result:
                if record["direct_name"]:
                    chain.append({
                        "from": record["pod"],
                        "relationship": record["rel1"],
                        "to": record["direct_name"],
                        "to_type": record["direct_type"]
                    })
                if record["indirect_name"]:
                    chain.append({
                        "from": record["direct_name"],
                        "relationship": record["rel2"],
                        "to": record["indirect_name"],
                        "to_type": record["indirect_type"]
                    })
            return chain

    # ============================================================
    # NAMESPACE CONTEXT
    # ============================================================
    def get_namespace_context(self, namespace):
        """Get all resources in a namespace."""
        with self.driver.session() as session:
            query = """
            MATCH (n {namespace: $namespace})
            RETURN labels(n)[0] AS type, count(*) AS count
            ORDER BY type
            """
            result = session.run(query, namespace=namespace)
            return [{"type": r["type"], "count": r["count"]} for r in result]

    # ============================================================
    # FAILING PODS
    # ============================================================
    def get_failing_pods(self):
        """Get all pods that are not running."""
        with self.driver.session() as session:
            query = """
            MATCH (p:Pod)
            WHERE p.status <> 'Running'
            RETURN p.name AS name, p.namespace AS namespace,
                   p.status AS status, p.restart_count AS restarts
            ORDER BY p.restart_count DESC
            """
            result = session.run(query)
            return [dict(r) for r in result]

    # ============================================================
    # HIGH RESTART PODS
    # ============================================================
    def get_high_restart_pods(self, threshold=3):
        """Get pods with high restart counts."""
        with self.driver.session() as session:
            query = """
            MATCH (p:Pod)
            WHERE p.restart_count >= $threshold
            RETURN p.name AS name, p.namespace AS namespace,
                   p.status AS status, p.restart_count AS restarts
            ORDER BY p.restart_count DESC
            """
            result = session.run(query, threshold=threshold)
            return [dict(r) for r in result]

    # ============================================================
    # SERVICES WITHOUT PODS
    # ============================================================
    def get_orphan_services(self):
        """Get services that don't expose any pods."""
        with self.driver.session() as session:
            query = """
            MATCH (s:Service)
            WHERE NOT (s)-[:EXPOSES]->(:Pod)
            RETURN s.name AS name, s.namespace AS namespace, s.type AS type
            """
            result = session.run(query)
            return [dict(r) for r in result]

    # ============================================================
    # GRAPH SUMMARY
    # ============================================================
    def get_graph_summary(self):
        """Get a summary of the entire graph."""
        with self.driver.session() as session:
            # Node counts
            nodes = session.run(
                "MATCH (n) RETURN labels(n)[0] AS label, count(*) AS count ORDER BY label"
            )
            node_summary = {r["label"]: r["count"] for r in nodes}

            # Relationship counts
            rels = session.run(
                "MATCH ()-[r]->() RETURN type(r) AS type, count(*) AS count ORDER BY type"
            )
            rel_summary = {r["type"]: r["count"] for r in rels}

            return {
                "nodes": node_summary,
                "relationships": rel_summary
            }

    # ============================================================
    # FULL CONTEXT FOR RCA
    # ============================================================
    def get_full_context(self, pod_name, namespace):
        """Get complete context for RCA."""
        context = {
            "pod": self.get_pod_context(pod_name, namespace),
            "dependency_chain": self.get_dependency_chain(pod_name, namespace),
            "namespace_resources": self.get_namespace_context(namespace),
            "graph_summary": self.get_graph_summary()
        }
        return context

    def format_context_for_llm(self, context):
        """Format the context as a readable string for the LLM."""
        lines = []

        # Pod info
        pod = context.get("pod", {})
        if pod:
            lines.append("## POD INFORMATION")
            lines.append(f"- Pod Name: {pod.get('pod_name', 'N/A')}")
            lines.append(f"- Namespace: {pod.get('namespace', 'N/A')}")
            lines.append(f"- Status: {pod.get('pod_status', 'N/A')}")
            lines.append(f"- Restart Count: {pod.get('restart_count', 0)}")
            lines.append(f"- Node: {pod.get('node_name', 'N/A')} ({pod.get('node_status', 'N/A')})")
            lines.append(f"- Deployment: {pod.get('deployment_name', 'N/A')}")
            lines.append(f"- Services: {', '.join(pod.get('services', []))}")
            lines.append("")

        # Dependency chain
        chain = context.get("dependency_chain", [])
        if chain:
            lines.append("## DEPENDENCY CHAIN")
            for link in chain:
                lines.append(f"- {link['from']} --[{link['relationship']}]--> {link['to']} ({link['to_type']})")
            lines.append("")

        # Namespace resources
        ns_res = context.get("namespace_resources", [])
        if ns_res:
            lines.append("## NAMESPACE RESOURCES")
            for res in ns_res:
                lines.append(f"- {res['type']}: {res['count']}")
            lines.append("")

        # Graph summary
        summary = context.get("graph_summary", {})
        if summary:
            lines.append("## GRAPH SUMMARY")
            lines.append("Nodes:")
            for label, count in summary.get("nodes", {}).items():
                lines.append(f"  - {label}: {count}")
            lines.append("Relationships:")
            for rel, count in summary.get("relationships", {}).items():
                lines.append(f"  - {rel}: {count}")

        return "\n".join(lines)


if __name__ == "__main__":
    print("=" * 60)
    print("🧪 TESTING GRAPHRAG")
    print("=" * 60)

    graphrag = GraphRAG()

    # Get graph summary
    summary = graphrag.get_graph_summary()
    print("\n📊 Graph Summary:")
    print(f"   Nodes: {summary['nodes']}")
    print(f"   Relationships: {summary['relationships']}")

    # Get failing pods
    failing = graphrag.get_failing_pods()
    print(f"\n🔴 Failing Pods: {len(failing)}")
    for pod in failing[:5]:
        print(f"   - {pod['name']} ({pod['namespace']}): {pod['status']}")

    # Get high restart pods
    high_restart = graphrag.get_high_restart_pods()
    print(f"\n⚠️  High Restart Pods: {len(high_restart)}")
    for pod in high_restart[:5]:
        print(f"   - {pod['name']} ({pod['namespace']}): {pod['restarts']} restarts")

    graphrag.close()
    print("\n✅ GraphRAG test complete!")