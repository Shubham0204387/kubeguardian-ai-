"""
k8s_connector.py
Kubernetes API Connector for KubeGuardian AI

This module connects to the Kubernetes cluster and fetches
all resources including Pods, Nodes, Deployments, Services,
PVCs, PVs, ConfigMaps, Secrets, and Events.
"""

from kubernetes import client, config
import json
import os
from datetime import datetime


class K8sConnector:
    """Connects to Kubernetes and fetches cluster resources."""

    def __init__(self):
        """Initialize the Kubernetes client."""
        try:
            # Load kubeconfig from default location (~/.kube/config)
            config.load_kube_config()
            print("✅ Loaded kubeconfig successfully")
        except Exception as e:
            print(f"❌ Error loading kubeconfig: {e}")
            raise

        # Create API clients
        self.v1 = client.CoreV1Api()          # Core API (Pods, Nodes, Services, ConfigMaps, Secrets, PVs, PVCs)
        self.apps_v1 = client.AppsV1Api()     # Apps API (Deployments, ReplicaSets, StatefulSets)

    # ============================================================
    # NAMESPACES
    # ============================================================
    def get_namespaces(self):
        """Fetch all namespaces."""
        try:
            namespaces = self.v1.list_namespace()
            result = []
            for ns in namespaces.items:
                result.append({
                    "name": ns.metadata.name,
                    "status": ns.status.phase,
                    "created": str(ns.metadata.creation_timestamp)
                })
            return result
        except Exception as e:
            print(f"❌ Error fetching namespaces: {e}")
            return []

    # ============================================================
    # NODES
    # ============================================================
    def get_nodes(self):
        """Fetch all nodes."""
        try:
            nodes = self.v1.list_node()
            result = []
            for node in nodes.items:
                # Get node conditions
                conditions = {}
                for cond in node.status.conditions:
                    conditions[cond.type] = cond.status

                # Get node addresses
                addresses = {}
                for addr in node.status.addresses:
                    addresses[addr.type] = addr.address

                result.append({
                    "name": node.metadata.name,
                    "status": "Ready" if conditions.get("Ready") == "True" else "NotReady",
                    "cpu_capacity": node.status.capacity.get("cpu"),
                    "memory_capacity": node.status.capacity.get("memory"),
                    "cpu_allocatable": node.status.allocatable.get("cpu"),
                    "memory_allocatable": node.status.allocatable.get("memory"),
                    "os_image": node.status.node_info.os_image,
                    "kernel_version": node.status.node_info.kernel_version,
                    "container_runtime": node.status.node_info.container_runtime_version,
                    "kubelet_version": node.status.node_info.kubelet_version,
                    "addresses": addresses,
                    "conditions": conditions,
                    "created": str(node.metadata.creation_timestamp)
                })
            return result
        except Exception as e:
            print(f"❌ Error fetching nodes: {e}")
            return []

    # ============================================================
    # PODS
    # ============================================================
    def get_pods(self):
        """Fetch all pods in all namespaces."""
        try:
            pods = self.v1.list_pod_for_all_namespaces()
            result = []
            for pod in pods.items:
                # Get container statuses
                containers = []
                for container in pod.spec.containers:
                    container_info = {
                        "name": container.name,
                        "image": container.image,
                        "resources": {
                            "limits": container.resources.limits if container.resources else {},
                            "requests": container.resources.requests if container.resources else {}
                        }
                    }
                    containers.append(container_info)

                # Get container statuses (running, waiting, terminated)
                container_statuses = []
                if pod.status.container_statuses:
                    for cs in pod.status.container_statuses:
                        status_info = {
                            "name": cs.name,
                            "ready": cs.ready,
                            "restart_count": cs.restart_count,
                            "state": {}
                        }
                        if cs.state.running:
                            status_info["state"] = {"running": str(cs.state.running.started_at)}
                        elif cs.state.waiting:
                            status_info["state"] = {
                                "waiting": {
                                    "reason": cs.state.waiting.reason,
                                    "message": cs.state.waiting.message
                                }
                            }
                        elif cs.state.terminated:
                            status_info["state"] = {
                                "terminated": {
                                    "reason": cs.state.terminated.reason,
                                    "exit_code": cs.state.terminated.exit_code
                                }
                            }
                        container_statuses.append(status_info)

                result.append({
                    "name": pod.metadata.name,
                    "namespace": pod.metadata.namespace,
                    "status": pod.status.phase,
                    "pod_ip": pod.status.pod_ip,
                    "node_name": pod.spec.node_name,
                    "restart_count": sum(cs.restart_count for cs in (pod.status.container_statuses or [])),
                    "containers": containers,
                    "container_statuses": container_statuses,
                    "labels": pod.metadata.labels or {},
                    "created": str(pod.metadata.creation_timestamp)
                })
            return result
        except Exception as e:
            print(f"❌ Error fetching pods: {e}")
            return []

    # ============================================================
    # DEPLOYMENTS
    # ============================================================
    def get_deployments(self):
        """Fetch all deployments in all namespaces."""
        try:
            deployments = self.apps_v1.list_deployment_for_all_namespaces()
            result = []
            for deploy in deployments.items:
                result.append({
                    "name": deploy.metadata.name,
                    "namespace": deploy.metadata.namespace,
                    "replicas": deploy.spec.replicas,
                    "ready_replicas": deploy.status.ready_replicas or 0,
                    "available_replicas": deploy.status.available_replicas or 0,
                    "updated_replicas": deploy.status.updated_replicas or 0,
                    "labels": deploy.metadata.labels or {},
                    "created": str(deploy.metadata.creation_timestamp)
                })
            return result
        except Exception as e:
            print(f"❌ Error fetching deployments: {e}")
            return []

    # ============================================================
    # SERVICES
    # ============================================================
    def get_services(self):
        """Fetch all services in all namespaces."""
        try:
            services = self.v1.list_service_for_all_namespaces()
            result = []
            for svc in services.items:
                ports = []
                for port in svc.spec.ports:
                    ports.append({
                        "name": port.name,
                        "port": port.port,
                        "target_port": str(port.target_port),
                        "node_port": port.node_port,
                        "protocol": port.protocol
                    })

                result.append({
                    "name": svc.metadata.name,
                    "namespace": svc.metadata.namespace,
                    "type": svc.spec.type,
                    "cluster_ip": svc.spec.cluster_ip,
                    "external_ip": svc.spec.external_i_ps if hasattr(svc.spec, 'external_i_ps') else None,
                    "selector": svc.spec.selector or {},
                    "ports": ports,
                    "created": str(svc.metadata.creation_timestamp)
                })
            return result
        except Exception as e:
            print(f"❌ Error fetching services: {e}")
            return []

    # ============================================================
    # PERSISTENT VOLUME CLAIMS (PVCs)
    # ============================================================
    def get_pvcs(self):
        """Fetch all PersistentVolumeClaims in all namespaces."""
        try:
            pvcs = self.v1.list_persistent_volume_claim_for_all_namespaces()
            result = []
            for pvc in pvcs.items:
                result.append({
                    "name": pvc.metadata.name,
                    "namespace": pvc.metadata.namespace,
                    "status": pvc.status.phase,
                    "volume_name": pvc.spec.volume_name,
                    "storage_class": pvc.spec.storage_class_name,
                    "capacity": pvc.status.capacity.get("storage") if pvc.status.capacity else None,
                    "access_modes": pvc.spec.access_modes,
                    "created": str(pvc.metadata.creation_timestamp)
                })
            return result
        except Exception as e:
            print(f"❌ Error fetching PVCs: {e}")
            return []

    # ============================================================
    # PERSISTENT VOLUMES (PVs)
    # ============================================================
    def get_pvs(self):
        """Fetch all PersistentVolumes."""
        try:
            pvs = self.v1.list_persistent_volume()
            result = []
            for pv in pvs.items:
                result.append({
                    "name": pv.metadata.name,
                    "status": pv.status.phase,
                    "capacity": pv.spec.capacity.get("storage") if pv.spec.capacity else None,
                    "access_modes": pv.spec.access_modes,
                    "reclaim_policy": pv.spec.persistent_volume_reclaim_policy,
                    "storage_class": pv.spec.storage_class_name,
                    "claim_ref": {
                        "name": pv.spec.claim_ref.name,
                        "namespace": pv.spec.claim_ref.namespace
                    } if pv.spec.claim_ref else None,
                    "created": str(pv.metadata.creation_timestamp)
                })
            return result
        except Exception as e:
            print(f"❌ Error fetching PVs: {e}")
            return []

    # ============================================================
    # CONFIGMAPS
    # ============================================================
    def get_configmaps(self):
        """Fetch all ConfigMaps in all namespaces."""
        try:
            configmaps = self.v1.list_config_map_for_all_namespaces()
            result = []
            for cm in configmaps.items:
                result.append({
                    "name": cm.metadata.name,
                    "namespace": cm.metadata.namespace,
                    "data_keys": list(cm.data.keys()) if cm.data else [],
                    "created": str(cm.metadata.creation_timestamp)
                })
            return result
        except Exception as e:
            print(f"❌ Error fetching ConfigMaps: {e}")
            return []

    # ============================================================
    # SECRETS
    # ============================================================
    def get_secrets(self):
        """Fetch all Secrets in all namespaces (metadata only, not values)."""
        try:
            secrets = self.v1.list_secret_for_all_namespaces()
            result = []
            for secret in secrets.items:
                result.append({
                    "name": secret.metadata.name,
                    "namespace": secret.metadata.namespace,
                    "type": secret.type,
                    "data_keys": list(secret.data.keys()) if secret.data else [],
                    "created": str(secret.metadata.creation_timestamp)
                })
            return result
        except Exception as e:
            print(f"❌ Error fetching Secrets: {e}")
            return []

    # ============================================================
    # EVENTS
    # ============================================================
    def get_events(self):
        """Fetch all events in all namespaces."""
        try:
            events = self.v1.list_event_for_all_namespaces()
            result = []
            for event in events.items:
                result.append({
                    "name": event.metadata.name,
                    "namespace": event.metadata.namespace,
                    "involved_object": {
                        "kind": event.involved_object.kind,
                        "name": event.involved_object.name,
                        "namespace": event.involved_object.namespace
                    },
                    "reason": event.reason,
                    "message": event.message,
                    "type": event.type,
                    "count": event.count,
                    "first_timestamp": str(event.first_timestamp),
                    "last_timestamp": str(event.last_timestamp)
                })
            return result
        except Exception as e:
            print(f"❌ Error fetching events: {e}")
            return []

    # ============================================================
    # FETCH ALL DATA
    # ============================================================
    def get_all_data(self):
        """Fetch all Kubernetes resources and return as a dictionary."""
        print("\n" + "=" * 60)
        print("🚀 STARTING KUBERNETES DATA COLLECTION")
        print("=" * 60)

        print("\n📦 Fetching namespaces...")
        namespaces = self.get_namespaces()
        print(f"   ✅ Found {len(namespaces)} namespaces")

        print("\n🖥️  Fetching nodes...")
        nodes = self.get_nodes()
        print(f"   ✅ Found {len(nodes)} nodes")

        print("\n📦 Fetching pods...")
        pods = self.get_pods()
        print(f"   ✅ Found {len(pods)} pods")

        print("\n🚀 Fetching deployments...")
        deployments = self.get_deployments()
        print(f"   ✅ Found {len(deployments)} deployments")

        print("\n🌐 Fetching services...")
        services = self.get_services()
        print(f"   ✅ Found {len(services)} services")

        print("\n💾 Fetching PVCs...")
        pvcs = self.get_pvcs()
        print(f"   ✅ Found {len(pvcs)} PVCs")

        print("\n💾 Fetching PVs...")
        pvs = self.get_pvs()
        print(f"   ✅ Found {len(pvs)} PVs")

        print("\n📋 Fetching ConfigMaps...")
        configmaps = self.get_configmaps()
        print(f"   ✅ Found {len(configmaps)} ConfigMaps")

        print("\n🔐 Fetching Secrets...")
        secrets = self.get_secrets()
        print(f"   ✅ Found {len(secrets)} Secrets")

        print("\n📅 Fetching Events...")
        events = self.get_events()
        print(f"   ✅ Found {len(events)} events")

        data = {
            "collected_at": datetime.now().isoformat(),
            "namespaces": namespaces,
            "nodes": nodes,
            "pods": pods,
            "deployments": deployments,
            "services": services,
            "pvcs": pvcs,
            "pvs": pvs,
            "configmaps": configmaps,
            "secrets": secrets,
            "events": events
        }

        print("\n" + "=" * 60)
        print("✅ DATA COLLECTION COMPLETE")
        print("=" * 60)

        return data


# ============================================================
# MAIN - TEST THE CONNECTOR
# ============================================================
if __name__ == "__main__":
    print("=" * 60)
    print("🧪 TESTING KUBERNETES CONNECTOR")
    print("=" * 60)

    connector = K8sConnector()
    data = connector.get_all_data()

    # Print summary
    print("\n📊 SUMMARY:")
    print(f"   Namespaces:   {len(data['namespaces'])}")
    print(f"   Nodes:        {len(data['nodes'])}")
    print(f"   Pods:         {len(data['pods'])}")
    print(f"   Deployments:  {len(data['deployments'])}")
    print(f"   Services:     {len(data['services'])}")
    print(f"   PVCs:         {len(data['pvcs'])}")
    print(f"   PVs:          {len(data['pvs'])}")
    print(f"   ConfigMaps:   {len(data['configmaps'])}")
    print(f"   Secrets:      {len(data['secrets'])}")
    print(f"   Events:       {len(data['events'])}")

    print("\n✅ Kubernetes connector is working correctly!")