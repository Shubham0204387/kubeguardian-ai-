"""
app.py
Flask Backend for KubeGuardian AI Dashboard

This module serves the web dashboard and provides REST API endpoints.
"""

import json
import os
import sys
import subprocess
import jwt
import bcrypt
import sqlite3
from datetime import datetime, timedelta
from collections import defaultdict
from functools import wraps
from flask import Flask, jsonify, render_template, send_from_directory, request
from flask_cors import CORS
from langchain_community.llms import Ollama

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rca_engine.graphrag import GraphRAG
from data_collector.k8s_connector import K8sConnector
from security_scanner.misconfig_detector import MisconfigDetector
from remediation.remediation_engine import RemediationEngine

app = Flask(__name__, static_folder='../dashboard', template_folder='../dashboard')
CORS(app, resources={r"/api/*": {"origins": "*"}})

# Paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DATA_DIR = os.path.join(BASE_DIR, "data")

# Auth Config
JWT_SECRET = "kubeguardian-secret-key-change-in-production-2026"
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_HOURS = 24
DB_PATH = os.path.join(BASE_DIR, "data", "users.db")


# ============================================================
# AUTH DATABASE HELPERS
# ============================================================
def init_user_db():
    """Initialize the users database."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            full_name TEXT,
            email TEXT,
            role TEXT DEFAULT 'viewer',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            last_login TEXT
        )
    """)
    
    cursor.execute("SELECT COUNT(*) FROM users WHERE username = 'admin'")
    if cursor.fetchone()[0] == 0:
        hashed = bcrypt.hashpw("admin123".encode('utf-8'), bcrypt.gensalt())
        cursor.execute("""
            INSERT INTO users (username, password_hash, full_name, email, role)
            VALUES (?, ?, ?, ?, ?)
        """, ("admin", hashed.decode('utf-8'), "Administrator", "admin@kubeguardian.ai", "admin"))
        print("✅ Default admin user created (admin/admin123)")
    
    conn.commit()
    conn.close()


def get_user_by_username(username):
    """Get user by username."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()
    return dict(user) if user else None


def verify_password(password, password_hash):
    """Verify password against hash."""
    try:
        return bcrypt.checkpw(password.encode('utf-8'), password_hash.encode('utf-8'))
    except Exception:
        return False


def generate_token(user):
    """Generate JWT token."""
    payload = {
        "user_id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "exp": datetime.utcnow() + timedelta(hours=JWT_EXPIRY_HOURS)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token):
    """Decode and verify JWT token."""
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def require_auth(f):
    """Decorator to require authentication."""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ")[1]
        if not token:
            token = request.args.get("token")
        if not token:
            return jsonify({"error": "Authentication required"}), 401
        payload = decode_token(token)
        if not payload:
            return jsonify({"error": "Invalid or expired token"}), 401
        request.user = payload
        return f(*args, **kwargs)
    return decorated


# ============================================================
# AI CHATBOT (Phase 8)
# ============================================================
_chat_llm = None

def get_chat_llm():
    """Lazy-load the LLM for chat."""
    global _chat_llm
    if _chat_llm is None:
        try:
            _chat_llm = Ollama(
                model="llama3.2:3b",
                temperature=0.3,
                num_predict=512
            )
            print("✅ Chat LLM loaded")
        except Exception as e:
            print(f"❌ Chat LLM failed to load: {e}")
            _chat_llm = None
    return _chat_llm


def build_cluster_context():
    """Build a compact context of the cluster for the chatbot."""
    try:
        k8s = K8sConnector()
        pods = k8s.get_pods()
        nodes = k8s.get_nodes()
        deployments = k8s.get_deployments()
        services = k8s.get_services()

        running = len([p for p in pods if p.get("status") == "Running"])
        failing = [p for p in pods if p.get("status") != "Running"]

        # Load graph summary
        graph_summary = {}
        try:
            graphrag = GraphRAG()
            graph_summary = graphrag.get_graph_summary()
            graphrag.close()
        except Exception:
            pass

        # Load security score
        security = load_json("security_report.json") or {}
        security_score = security.get("security_score", 0)

        # Load incidents
        incidents_count = 0
        if os.path.exists(DATA_DIR):
            for filename in os.listdir(DATA_DIR):
                if filename.startswith("rca_") and filename.endswith(".json"):
                    incidents_count += 1

        # Build text context
        context = f"""
You are KubeGuardian AI, an expert Kubernetes assistant.

CURRENT CLUSTER STATE:
- Total Pods: {len(pods)}
- Running Pods: {running}
- Failing Pods: {len(failing)}
- Total Nodes: {len(nodes)}
- Total Deployments: {len(deployments)}
- Total Services: {len(services)}
- Security Score: {security_score}/100
- Total AI Incidents: {incidents_count}

KNOWLEDGE GRAPH NODES:
{graph_summary.get('nodes', {})}

KNOWLEDGE GRAPH RELATIONSHIPS:
{graph_summary.get('relationships', {})}
"""

        if failing:
            context += "\nFAILING PODS:\n"
            for p in failing[:5]:
                context += f"- {p.get('name')} in {p.get('namespace')} (Status: {p.get('status')}, Restarts: {p.get('restart_count', 0)})\n"

        # Add latest incident if exists
        latest_incident = None
        latest_time = ""
        if os.path.exists(DATA_DIR):
            for filename in os.listdir(DATA_DIR):
                if filename.startswith("rca_") and filename.endswith(".json"):
                    data = load_json(filename)
                    if data and data.get("analyzed_at", "") > latest_time:
                        latest_time = data.get("analyzed_at", "")
                        latest_incident = data

        if latest_incident:
            context += f"""
LATEST AI INCIDENT ANALYSIS:
- Pod: {latest_incident.get('pod_name')}
- Root Cause: {latest_incident.get('root_cause')}
- Severity: {latest_incident.get('severity')}
- Confidence: {latest_incident.get('confidence')}%
"""

        return context.strip()
    except Exception as e:
        return f"Could not load cluster context: {e}"


@app.route("/api/chat", methods=["POST"])
def chat():
    """Handle chatbot questions with cluster context."""
    try:
        data = request.get_json() or {}
        user_message = (data.get("message") or "").strip()
        history = data.get("history") or []

        if not user_message:
            return jsonify({"error": "Message is required"}), 400

        if len(user_message) > 1000:
            return jsonify({"error": "Message too long (max 1000 chars)"}), 400

        llm = get_chat_llm()
        if not llm:
            return jsonify({
                "error": "AI model not available. Please ensure Ollama is running.",
                "response": "I'm sorry, but my AI model isn't loaded right now. Please start Ollama and try again."
            }), 503

        # Build context
        cluster_context = build_cluster_context()

        # Build conversation history (last 4 messages)
        history_text = ""
        for msg in history[-4:]:
            role = "User" if msg.get("role") == "user" else "Assistant"
            history_text += f"{role}: {msg.get('content', '')}\n"

        # Build final prompt
        prompt = f"""{cluster_context}

CONVERSATION HISTORY:
{history_text}
User: {user_message}
Assistant:"""

        # Call LLM
        try:
            response = llm.invoke(prompt)
        except Exception as e:
            print(f"LLM error: {e}")
            return jsonify({
                "error": str(e),
                "response": "I had trouble thinking about that. Please try again."
            }), 500

        return jsonify({
            "success": True,
            "response": response.strip(),
            "timestamp": datetime.now().isoformat()
        })

    except Exception as e:
        print(f"Chat error: {e}")
        return jsonify({"error": str(e), "response": "Something went wrong."}), 500


# ============================================================
# HELPER FUNCTIONS
# ============================================================
def load_json(filename):
    """Load a JSON file from the data directory."""
    filepath = os.path.join(DATA_DIR, filename)
    if os.path.exists(filepath):
        try:
            with open(filepath, "r") as f:
                return json.load(f)
        except Exception as e:
            print(f"Error loading {filename}: {e}")
            return None
    return None


def run_kubectl(args, timeout=15):
    """Run a kubectl command and return stdout."""
    try:
        result = subprocess.run(
            ["kubectl"] + args,
            capture_output=True, text=True, timeout=timeout
        )
        if result.returncode == 0:
            return result.stdout
        return result.stderr
    except Exception as e:
        return f"Error: {e}"


# ============================================================
# DASHBOARD ROUTES
# ============================================================
@app.route("/")
def index():
    """Serve the main dashboard."""
    return render_template("index.html")


@app.route("/login")
def login_page():
    """Serve the login page."""
    return render_template("login.html")


@app.route("/static/<path:path>")
def serve_static(path):
    """Serve static files (CSS, JS)."""
    return send_from_directory(os.path.join(BASE_DIR, "src", "dashboard", "static"), path)


# ============================================================
# API ROUTES - HEALTH
# ============================================================
@app.route("/api/health")
def health():
    """Health check endpoint."""
    return jsonify({
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "version": "1.0.0"
    })


# ============================================================
# API ROUTES - AUTHENTICATION
# ============================================================
@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    """Authenticate user and return JWT token."""
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "No data provided"}), 400
        
        username = data.get("username", "").strip()
        password = data.get("password", "")
        
        if not username or not password:
            return jsonify({"error": "Username and password required"}), 400
        
        user = get_user_by_username(username)
        if not user:
            return jsonify({"error": "Invalid username or password"}), 401
        
        if not verify_password(password, user["password_hash"]):
            return jsonify({"error": "Invalid username or password"}), 401
        
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("UPDATE users SET last_login = ? WHERE id = ?",
                       (datetime.now().isoformat(), user["id"]))
        conn.commit()
        conn.close()
        
        token = generate_token(user)
        
        return jsonify({
            "success": True,
            "token": token,
            "user": {
                "id": user["id"],
                "username": user["username"],
                "full_name": user["full_name"],
                "email": user["email"],
                "role": user["role"]
            },
            "expires_in": JWT_EXPIRY_HOURS * 3600
        })
    except Exception as e:
        print(f"Login error: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/api/auth/verify", methods=["GET"])
def auth_verify():
    """Verify a JWT token."""
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    if not token:
        token = request.args.get("token", "")
    
    payload = decode_token(token)
    if not payload:
        return jsonify({"valid": False}), 401
    
    user = get_user_by_username(payload["username"])
    if not user:
        return jsonify({"valid": False}), 401
    
    return jsonify({
        "valid": True,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "full_name": user["full_name"],
            "email": user["email"],
            "role": user["role"]
        }
    })


@app.route("/api/auth/logout", methods=["POST"])
def auth_logout():
    """Logout endpoint."""
    return jsonify({"success": True, "message": "Logged out successfully"})


@app.route("/api/auth/users", methods=["GET"])
@require_auth
def auth_list_users():
    """List all users (admin only)."""
    if request.user.get("role") != "admin":
        return jsonify({"error": "Admin access required"}), 403
    
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, full_name, email, role, created_at, last_login FROM users")
    users = [dict(row) for row in cursor.fetchall()]
    conn.close()
    
    return jsonify({"total": len(users), "users": users})


@app.route("/api/auth/register", methods=["POST"])
@require_auth
def auth_register():
    """Register a new user (admin only)."""
    if request.user.get("role") != "admin":
        return jsonify({"error": "Admin access required"}), 403
    
    try:
        data = request.get_json()
        username = data.get("username", "").strip()
        password = data.get("password", "")
        full_name = data.get("full_name", "")
        email = data.get("email", "")
        role = data.get("role", "viewer")
        
        if not username or not password:
            return jsonify({"error": "Username and password required"}), 400
        
        hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
        
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        try:
            cursor.execute("""
                INSERT INTO users (username, password_hash, full_name, email, role)
                VALUES (?, ?, ?, ?, ?)
            """, (username, hashed.decode('utf-8'), full_name, email, role))
            conn.commit()
            user_id = cursor.lastrowid
        except sqlite3.IntegrityError:
            conn.close()
            return jsonify({"error": "Username already exists"}), 409
        conn.close()
        
        return jsonify({
            "success": True,
            "user_id": user_id,
            "message": f"User {username} created successfully"
        }), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ============================================================
# API ROUTES - CLUSTER
# ============================================================
@app.route("/api/cluster/status")
def cluster_status():
    """Get overall cluster status."""
    try:
        k8s = K8sConnector()
        pods = k8s.get_pods()
        nodes = k8s.get_nodes()
        deployments = k8s.get_deployments()
        services = k8s.get_services()
        pvcs = k8s.get_pvcs()
        pvs = k8s.get_pvs()

        running = len([p for p in pods if p.get("status") == "Running"])
        health = round((running / len(pods)) * 100, 1) if pods else 100

        # Namespace breakdown
        namespaces = {}
        for p in pods:
            ns = p.get("namespace", "default")
            if ns not in namespaces:
                namespaces[ns] = {"total": 0, "running": 0}
            namespaces[ns]["total"] += 1
            if p.get("status") == "Running":
                namespaces[ns]["running"] += 1

        return jsonify({
            "health_score": health,
            "total_pods": len(pods),
            "running_pods": running,
            "total_nodes": len(nodes),
            "total_deployments": len(deployments),
            "total_services": len(services),
            "total_pvcs": len(pvcs),
            "total_pvs": len(pvs),
            "namespaces": namespaces,
            "timestamp": datetime.now().isoformat()
        })
    except Exception as e:
        print(f"Error in cluster_status: {e}")
        return jsonify({
            "health_score": 0, "total_pods": 0, "running_pods": 0,
            "total_nodes": 0, "total_deployments": 0, "total_services": 0,
            "total_pvcs": 0, "total_pvs": 0, "namespaces": {},
            "error": str(e)
        }), 200


@app.route("/api/cluster/pods")
def cluster_pods():
    """Get all pods."""
    try:
        k8s = K8sConnector()
        pods = k8s.get_pods()
        return jsonify({
            "total": len(pods),
            "pods": [{
                "name": p.get("name"),
                "namespace": p.get("namespace"),
                "status": p.get("status"),
                "node": p.get("node_name"),
                "restarts": p.get("restart_count", 0),
                "created": p.get("created")
            } for p in pods]
        })
    except Exception as e:
        return jsonify({"error": str(e), "total": 0, "pods": []}), 200


@app.route("/api/cluster/nodes")
def cluster_nodes():
    """Get all nodes."""
    try:
        k8s = K8sConnector()
        nodes = k8s.get_nodes()
        return jsonify({"total": len(nodes), "nodes": nodes})
    except Exception as e:
        return jsonify({"error": str(e), "total": 0, "nodes": []}), 200


@app.route("/api/cluster/deployments")
def cluster_deployments():
    """Get all deployments."""
    try:
        k8s = K8sConnector()
        deployments = k8s.get_deployments()
        return jsonify({"total": len(deployments), "deployments": deployments})
    except Exception as e:
        return jsonify({"error": str(e), "total": 0, "deployments": []}), 200


@app.route("/api/cluster/services")
def cluster_services():
    """Get all services."""
    try:
        k8s = K8sConnector()
        services = k8s.get_services()
        return jsonify({"total": len(services), "services": services})
    except Exception as e:
        return jsonify({"error": str(e), "total": 0, "services": []}), 200


# ============================================================
# API ROUTES - NODE DETAILS
# ============================================================
@app.route("/api/nodes/<node_name>")
def node_detail(node_name):
    """Get detailed information about a specific node."""
    try:
        k8s = K8sConnector()
        nodes = k8s.get_nodes()
        pods = k8s.get_pods()

        node = None
        for n in nodes:
            if n.get("name") == node_name:
                node = n
                break

        if not node:
            return jsonify({"error": "Node not found"}), 404

        node_pods = [p for p in pods if p.get("node_name") == node_name]

        return jsonify({
            "node": node,
            "pods": node_pods,
            "pod_count": len(node_pods),
            "summary": {
                "total_pods": len(node_pods),
                "running_pods": len([p for p in node_pods if p.get("status") == "Running"]),
                "total_cpu": node.get("cpu_capacity", "N/A"),
                "total_memory": node.get("memory_capacity", "N/A")
            }
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ============================================================
# API ROUTES - POD DETAILS
# ============================================================
@app.route("/api/pods/<pod_name>")
def pod_detail(pod_name):
    """Get detailed information about a specific pod."""
    try:
        k8s = K8sConnector()
        pods = k8s.get_pods()

        pod = None
        for p in pods:
            if p.get("name") == pod_name:
                pod = p
                break

        if not pod:
            return jsonify({"error": "Pod not found"}), 404

        namespace = pod.get("namespace", "default")

        logs = run_kubectl(["logs", pod_name, "-n", namespace, "--tail", "100"])
        if not logs:
            logs = "No logs available"

        events = []
        events_raw = run_kubectl([
            "get", "events", "-n", namespace,
            "--field-selector", f"involvedObject.name={pod_name}",
            "-o", "json"
        ])
        try:
            events_data = json.loads(events_raw)
            for item in events_data.get("items", []):
                events.append({
                    "type": item.get("type", ""),
                    "reason": item.get("reason", ""),
                    "message": item.get("message", ""),
                    "count": item.get("count", 1),
                    "first_timestamp": str(item.get("firstTimestamp", "")),
                    "last_timestamp": str(item.get("lastTimestamp", ""))
                })
        except Exception:
            pass

        rca_report = None
        if os.path.exists(DATA_DIR):
            for filename in os.listdir(DATA_DIR):
                if filename.startswith("rca_") and pod_name in filename:
                    rca_report = load_json(filename)
                    break

        security_findings = []
        security_report = load_json("security_report.json")
        if security_report:
            for issue in security_report.get("details", {}).get("misconfig_issues", []):
                if issue.get("pod") == pod_name:
                    security_findings.append(issue)

        return jsonify({
            "pod": pod,
            "logs": logs,
            "events": events,
            "rca_report": rca_report,
            "security_findings": security_findings
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/pods/<pod_name>/logs")
def pod_logs(pod_name):
    """Get pod logs."""
    try:
        k8s = K8sConnector()
        pods = k8s.get_pods()

        pod = None
        for p in pods:
            if p.get("name") == pod_name:
                pod = p
                break

        if not pod:
            return jsonify({"error": "Pod not found"}), 404

        namespace = pod.get("namespace", "default")
        logs = run_kubectl(["logs", pod_name, "-n", namespace, "--tail", "200"])

        return jsonify({
            "pod_name": pod_name,
            "namespace": namespace,
            "logs": logs
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ============================================================
# API ROUTES - LOGS (ENHANCED)
# ============================================================
@app.route("/api/logs/pods")
def logs_pods_list():
    """Get list of all pods available for log viewing."""
    try:
        k8s = K8sConnector()
        pods = k8s.get_pods()

        pods_list = []
        for p in pods:
            pods_list.append({
                "name": p.get("name"),
                "namespace": p.get("namespace"),
                "status": p.get("status"),
                "containers": [c.get("name") for c in p.get("containers", [])]
            })

        namespaces = sorted(set(p["namespace"] for p in pods_list))

        return jsonify({
            "total": len(pods_list),
            "namespaces": namespaces,
            "pods": pods_list
        })
    except Exception as e:
        return jsonify({"error": str(e), "pods": [], "namespaces": []}), 200


@app.route("/api/logs/<pod_name>")
def logs_fetch(pod_name):
    """Fetch logs for a pod with customizable options."""
    try:
        namespace = request.args.get("namespace", "default")
        lines = request.args.get("lines", "100")
        container = request.args.get("container", None)
        previous = request.args.get("previous", "false").lower() == "true"

        cmd = ["logs", pod_name, "-n", namespace, "--tail", str(lines)]

        if container:
            cmd.extend(["-c", container])
        if previous:
            cmd.append("--previous")

        logs = run_kubectl(cmd, timeout=20)

        log_lines = []
        if logs:
            for idx, line in enumerate(logs.split("\n")):
                if not line.strip():
                    continue

                severity = "info"
                line_lower = line.lower()
                if "error" in line_lower or "fail" in line_lower or "exception" in line_lower:
                    severity = "error"
                elif "warn" in line_lower:
                    severity = "warning"
                elif "debug" in line_lower:
                    severity = "debug"

                log_lines.append({
                    "line_number": idx + 1,
                    "content": line,
                    "severity": severity
                })

        return jsonify({
            "pod_name": pod_name,
            "namespace": namespace,
            "container": container,
            "lines_requested": int(lines),
            "lines_returned": len(log_lines),
            "logs": log_lines,
            "raw": logs
        })
    except Exception as e:
        return jsonify({"error": str(e), "logs": []}), 200


@app.route("/api/logs/<pod_name>/containers")
def logs_containers(pod_name):
    """Get list of containers in a pod."""
    try:
        namespace = request.args.get("namespace", "default")
        result = run_kubectl([
            "get", "pod", pod_name, "-n", namespace,
            "-o", "jsonpath={.spec.containers[*].name}"
        ])
        containers = result.split() if result else []
        return jsonify({
            "pod_name": pod_name,
            "namespace": namespace,
            "containers": containers
        })
    except Exception as e:
        return jsonify({"error": str(e), "containers": []}), 200


# ============================================================
# API ROUTES - DEPLOYMENT DETAILS
# ============================================================
@app.route("/api/deployments/<deployment_name>")
def deployment_detail(deployment_name):
    """Get detailed information about a specific deployment."""
    try:
        k8s = K8sConnector()
        deployments = k8s.get_deployments()
        pods = k8s.get_pods()

        deployment = None
        for d in deployments:
            if d.get("name") == deployment_name:
                deployment = d
                break

        if not deployment:
            return jsonify({"error": "Deployment not found"}), 404

        deployment_pods = [
            p for p in pods
            if deployment_name in p.get("name", "") and
               p.get("namespace") == deployment.get("namespace")
        ]

        return jsonify({
            "deployment": deployment,
            "pods": deployment_pods,
            "pod_count": len(deployment_pods)
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ============================================================
# API ROUTES - SECURITY
# ============================================================
@app.route("/api/security/report")
def security_report():
    """Get the security report."""
    report = load_json("security_report.json")
    if report:
        return jsonify(report)
    return jsonify({
        "security_score": 0,
        "summary": {"total_issues": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
        "error": "Security report not found"
    }), 200


@app.route("/api/security/score")
def security_score():
    """Get just the security score."""
    report = load_json("security_report.json")
    if report:
        return jsonify({
            "score": report.get("security_score", 0),
            "summary": report.get("summary", {})
        })
    return jsonify({"score": 0, "summary": {}}), 200


@app.route("/api/security/vulnerabilities")
def security_vulnerabilities():
    """Get vulnerabilities from Trivy report."""
    report = load_json("trivy_report.json")
    if report:
        return jsonify({
            "total": report.get("total_vulnerabilities", 0),
            "images_scanned": report.get("total_images", 0),
            "vulnerabilities": report.get("vulnerabilities", [])[:200]
        })
    return jsonify({"total": 0, "vulnerabilities": []}), 200


@app.route("/api/security/all")
def security_all():
    """Get all security findings combined."""
    try:
        trivy = load_json("trivy_report.json") or {}
        kubescape = load_json("kubescape_report.json") or {}
        misconfig = load_json("misconfig_report.json") or {}
        combined = load_json("security_report.json") or {}

        return jsonify({
            "score": combined.get("security_score", 0),
            "summary": combined.get("summary", {}),
            "vulnerabilities": trivy.get("vulnerabilities", []),
            "kubescape_issues": kubescape.get("issues", []),
            "misconfig_issues": misconfig.get("issues", []),
            "images_scanned": trivy.get("total_images", 0),
            "total_vulnerabilities": trivy.get("total_vulnerabilities", 0)
        })
    except Exception as e:
        return jsonify({
            "score": 0, "summary": {}, "vulnerabilities": [],
            "kubescape_issues": [], "misconfig_issues": [], "error": str(e)
        }), 200


@app.route("/api/security/images")
def security_images():
    """Get vulnerability summary grouped by image."""
    try:
        trivy = load_json("trivy_report.json") or {}
        summary = trivy.get("summary", [])

        images = []
        for img in summary:
            images.append({
                "image": img.get("image", ""),
                "total_vulnerabilities": img.get("total_vulnerabilities", 0),
                "critical": img.get("critical", 0),
                "high": img.get("high", 0),
                "medium": img.get("medium", 0),
                "low": img.get("low", 0)
            })

        images.sort(key=lambda x: x["critical"] + x["high"], reverse=True)

        return jsonify({"total_images": len(images), "images": images})
    except Exception as e:
        return jsonify({"total_images": 0, "images": [], "error": str(e)}), 200


@app.route("/api/security/vulnerabilities/filter", methods=["GET"])
def security_vulnerabilities_filter():
    """Get filtered vulnerabilities with pagination."""
    try:
        trivy = load_json("trivy_report.json") or {}
        vulns = trivy.get("vulnerabilities", [])

        severity = request.args.get("severity", "").upper()
        search = request.args.get("search", "").lower()
        image = request.args.get("image", "")
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 50))

        filtered = vulns

        if severity and severity != "ALL":
            filtered = [v for v in filtered if v.get("severity", "").upper() == severity]

        if search:
            filtered = [v for v in filtered if
                search in v.get("vulnerability_id", "").lower() or
                search in v.get("package", "").lower() or
                search in v.get("title", "").lower()]

        if image:
            filtered = [v for v in filtered if v.get("image", "") == image]

        total = len(filtered)
        start = (page - 1) * per_page
        end = start + per_page
        paginated = filtered[start:end]

        return jsonify({
            "total": total, "page": page, "per_page": per_page,
            "total_pages": (total + per_page - 1) // per_page,
            "vulnerabilities": paginated
        })
    except Exception as e:
        return jsonify({"total": 0, "vulnerabilities": [], "error": str(e)}), 200


@app.route("/api/security/vulnerability/<vuln_id>")
def security_vulnerability_detail(vuln_id):
    """Get detailed information about a specific vulnerability."""
    try:
        trivy = load_json("trivy_report.json") or {}
        vulns = trivy.get("vulnerabilities", [])

        for v in vulns:
            if v.get("vulnerability_id") == vuln_id and v.get("package"):
                return jsonify(v)

        return jsonify({"error": "Vulnerability not found"}), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ============================================================
# API ROUTES - INCIDENTS
# ============================================================
@app.route("/api/incidents")
def incidents():
    """Get all RCA reports (incidents)."""
    try:
        incidents_list = []
        if os.path.exists(DATA_DIR):
            for filename in os.listdir(DATA_DIR):
                if filename.startswith("rca_") and filename.endswith(".json"):
                    data = load_json(filename)
                    if data:
                        incidents_list.append({
                            "incident_id": data.get("incident_id"),
                            "pod_name": data.get("pod_name"),
                            "namespace": data.get("namespace"),
                            "root_cause": data.get("root_cause"),
                            "explanation": data.get("explanation"),
                            "confidence": data.get("confidence"),
                            "severity": data.get("severity"),
                            "analyzed_at": data.get("analyzed_at"),
                            "file": filename
                        })
        incidents_list.sort(key=lambda x: x.get("analyzed_at", ""), reverse=True)
        return jsonify({"total": len(incidents_list), "incidents": incidents_list})
    except Exception as e:
        return jsonify({"error": str(e), "total": 0, "incidents": []}), 200


@app.route("/api/incidents/<incident_id>")
def incident_detail(incident_id):
    """Get a specific incident report."""
    try:
        for filename in os.listdir(DATA_DIR):
            if filename.startswith("rca_") and filename.endswith(".json"):
                data = load_json(filename)
                if data and data.get("incident_id") == incident_id:
                    return jsonify(data)
        return jsonify({"error": "Incident not found"}), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/incidents/enhanced")
def incidents_enhanced():
    """Get enhanced incidents with filters and pagination."""
    try:
        severity = request.args.get("severity", "").upper()
        search = request.args.get("search", "").lower()
        namespace = request.args.get("namespace", "")
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 20))
        sort_by = request.args.get("sort_by", "analyzed_at")
        sort_order = request.args.get("sort_order", "desc")

        incidents_list = []
        if os.path.exists(DATA_DIR):
            for filename in os.listdir(DATA_DIR):
                if filename.startswith("rca_") and filename.endswith(".json"):
                    data = load_json(filename)
                    if data:
                        incidents_list.append({
                            "incident_id": data.get("incident_id"),
                            "pod_name": data.get("pod_name"),
                            "namespace": data.get("namespace"),
                            "root_cause": data.get("root_cause"),
                            "explanation": data.get("explanation"),
                            "confidence": data.get("confidence"),
                            "severity": data.get("severity"),
                            "analyzed_at": data.get("analyzed_at"),
                            "file": filename
                        })

        filtered = incidents_list
        if severity and severity != "ALL":
            filtered = [i for i in filtered if (i.get("severity") or "").upper() == severity]
        if search:
            filtered = [i for i in filtered if
                search in (i.get("pod_name") or "").lower() or
                search in (i.get("root_cause") or "").lower()]
        if namespace:
            filtered = [i for i in filtered if i.get("namespace") == namespace]

        reverse = sort_order == "desc"
        filtered.sort(key=lambda x: x.get(sort_by, ""), reverse=reverse)

        total = len(filtered)
        start = (page - 1) * per_page
        end = start + per_page
        paginated = filtered[start:end]

        return jsonify({
            "total": total, "page": page, "per_page": per_page,
            "total_pages": (total + per_page - 1) // per_page,
            "incidents": paginated
        })
    except Exception as e:
        return jsonify({"error": str(e), "total": 0, "incidents": []}), 200


# ============================================================
# API ROUTES - ANALYTICS
# ============================================================
@app.route("/api/analytics/overview")
def analytics_overview():
    """Get analytics overview data."""
    try:
        incidents = []
        if os.path.exists(DATA_DIR):
            for filename in os.listdir(DATA_DIR):
                if filename.startswith("rca_") and filename.endswith(".json"):
                    data = load_json(filename)
                    if data:
                        incidents.append(data)

        cluster_data = load_json("cluster_data.json") or {}
        security = load_json("security_report.json") or {}

        total_incidents = len(incidents)
        critical_count = len([i for i in incidents if (i.get("severity") or "").upper() == "CRITICAL"])
        high_count = len([i for i in incidents if (i.get("severity") or "").upper() == "HIGH"])
        medium_count = len([i for i in incidents if (i.get("severity") or "").upper() == "MEDIUM"])
        low_count = len([i for i in incidents if (i.get("severity") or "").upper() == "LOW"])

        avg_confidence = 0
        if incidents:
            confidences = [i.get("confidence", 0) for i in incidents if i.get("confidence")]
            avg_confidence = round(sum(confidences) / len(confidences), 1) if confidences else 0

        pods = cluster_data.get("pods", [])
        total_restarts = sum(p.get("restart_count", 0) for p in pods)

        return jsonify({
            "total_incidents": total_incidents,
            "critical": critical_count, "high": high_count,
            "medium": medium_count, "low": low_count,
            "avg_confidence": avg_confidence,
            "total_pods": len(pods),
            "total_restarts": total_restarts,
            "security_score": security.get("security_score", 0)
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 200


@app.route("/api/analytics/trends")
def analytics_trends():
    """Get incident trends over time."""
    try:
        incidents = []
        if os.path.exists(DATA_DIR):
            for filename in os.listdir(DATA_DIR):
                if filename.startswith("rca_") and filename.endswith(".json"):
                    data = load_json(filename)
                    if data:
                        incidents.append(data)

        trend_data = defaultdict(lambda: {"count": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})

        for incident in incidents:
            analyzed_at = incident.get("analyzed_at", "")
            if analyzed_at:
                date = analyzed_at[:10]
                trend_data[date]["count"] += 1
                sev = (incident.get("severity") or "").upper()
                if sev == "CRITICAL": trend_data[date]["critical"] += 1
                elif sev == "HIGH": trend_data[date]["high"] += 1
                elif sev == "MEDIUM": trend_data[date]["medium"] += 1
                elif sev == "LOW": trend_data[date]["low"] += 1

        sorted_trends = [{"date": k, **v} for k, v in sorted(trend_data.items())]

        return jsonify({"total_days": len(sorted_trends), "trends": sorted_trends})
    except Exception as e:
        return jsonify({"error": str(e), "trends": []}), 200


@app.route("/api/analytics/categories")
def analytics_categories():
    """Get incident categories breakdown."""
    try:
        incidents = []
        if os.path.exists(DATA_DIR):
            for filename in os.listdir(DATA_DIR):
                if filename.startswith("rca_") and filename.endswith(".json"):
                    data = load_json(filename)
                    if data:
                        incidents.append(data)

        categories = defaultdict(int)

        for incident in incidents:
            root_cause = (incident.get("root_cause") or "Unknown").lower()
            category = "Other"
            if "memory" in root_cause or "oom" in root_cause: category = "Memory Issues"
            elif "cpu" in root_cause: category = "CPU Issues"
            elif "image" in root_cause: category = "Image Pull Issues"
            elif "storage" in root_cause or "volume" in root_cause: category = "Storage Issues"
            elif "network" in root_cause: category = "Network Issues"
            elif "config" in root_cause: category = "Config Issues"
            elif "resource" in root_cause or "limit" in root_cause: category = "Resource Limits"
            elif "restart" in root_cause: category = "Restart Issues"
            elif "scheduling" in root_cause: category = "Scheduling Issues"
            elif "permission" in root_cause or "rbac" in root_cause: category = "Permission Issues"

            categories[category] += 1

        result = [{"category": k, "count": v} for k, v in categories.items()]

        if not result:
            result = [
                {"category": "Resource Limits", "count": 1},
                {"category": "Memory Issues", "count": 0},
                {"category": "Image Pull Issues", "count": 0}
            ]

        return jsonify({"total": sum(c["count"] for c in result), "categories": result})
    except Exception as e:
        return jsonify({"error": str(e), "categories": []}), 200


@app.route("/api/analytics/pods")
def analytics_pods():
    """Get pod restart analysis."""
    try:
        cluster_data = load_json("cluster_data.json") or {}
        pods = cluster_data.get("pods", [])

        sorted_pods = sorted(pods, key=lambda p: p.get("restart_count", 0), reverse=True)

        top_restarted = [
            {
                "name": p.get("name"),
                "namespace": p.get("namespace"),
                "restarts": p.get("restart_count", 0),
                "status": p.get("status")
            }
            for p in sorted_pods[:10]
        ]

        return jsonify({"total_pods": len(pods), "top_restarted": top_restarted})
    except Exception as e:
        return jsonify({"error": str(e), "top_restarted": []}), 200


@app.route("/api/analytics/namespaces")
def analytics_namespaces():
    """Get incidents by namespace."""
    try:
        incidents = []
        if os.path.exists(DATA_DIR):
            for filename in os.listdir(DATA_DIR):
                if filename.startswith("rca_") and filename.endswith(".json"):
                    data = load_json(filename)
                    if data:
                        incidents.append(data)

        namespaces = defaultdict(int)

        for incident in incidents:
            ns = incident.get("namespace", "default")
            namespaces[ns] += 1

        result = [{"namespace": k, "count": v} for k, v in namespaces.items()]

        return jsonify({"total": sum(n["count"] for n in result), "namespaces": result})
    except Exception as e:
        return jsonify({"error": str(e), "namespaces": []}), 200


# ============================================================
# API ROUTES - KNOWLEDGE GRAPH
# ============================================================
@app.route("/api/graph/summary")
def graph_summary():
    """Get Knowledge Graph summary."""
    try:
        graphrag = GraphRAG()
        summary = graphrag.get_graph_summary()
        graphrag.close()
        return jsonify(summary)
    except Exception as e:
        print(f"Error in graph_summary: {e}")
        return jsonify({"nodes": {}, "relationships": {}, "error": str(e)}), 200


@app.route("/api/graph/failing-pods")
def failing_pods():
    """Get all failing pods from the graph."""
    try:
        graphrag = GraphRAG()
        failing = graphrag.get_failing_pods()
        high_restart = graphrag.get_high_restart_pods()
        graphrag.close()
        return jsonify({"failing_pods": failing, "high_restart_pods": high_restart})
    except Exception as e:
        return jsonify({"failing_pods": [], "high_restart_pods": [], "error": str(e)}), 200


@app.route("/api/graph/data")
def graph_data():
    """Get full graph data (nodes + relationships) for visualization."""
    try:
        from neo4j import GraphDatabase

        driver = GraphDatabase.driver(
            "bolt://localhost:7687",
            auth=("neo4j", "kubeguardian")
        )

        nodes = []
        relationships = []

        with driver.session() as session:
            node_result = session.run("""
                MATCH (n)
                RETURN id(n) AS id,
                       labels(n)[0] AS type,
                       COALESCE(n.name, 'unnamed') AS name,
                       COALESCE(n.namespace, '') AS namespace,
                       COALESCE(n.status, '') AS status
                LIMIT 500
            """)

            for record in node_result:
                nodes.append({
                    "id": record["id"],
                    "type": record["type"],
                    "name": record["name"],
                    "namespace": record["namespace"],
                    "status": record["status"]
                })

            rel_result = session.run("""
                MATCH (a)-[r]->(b)
                RETURN id(a) AS source,
                       id(b) AS target,
                       type(r) AS type
                LIMIT 1000
            """)

            for record in rel_result:
                relationships.append({
                    "source": record["source"],
                    "target": record["target"],
                    "type": record["type"]
                })

        driver.close()

        return jsonify({
            "nodes": nodes,
            "relationships": relationships,
            "node_count": len(nodes),
            "relationship_count": len(relationships)
        })
    except Exception as e:
        print(f"Error in graph_data: {e}")
        return jsonify({"nodes": [], "relationships": [], "error": str(e)}), 200


@app.route("/api/graph/node/<int:node_id>")
def graph_node_detail(node_id):
    """Get detailed information about a specific node in the graph."""
    try:
        from neo4j import GraphDatabase

        driver = GraphDatabase.driver(
            "bolt://localhost:7687",
            auth=("neo4j", "kubeguardian")
        )

        node_data = None
        neighbors = []

        with driver.session() as session:
            result = session.run("""
                MATCH (n)
                WHERE id(n) = $node_id
                RETURN id(n) AS id,
                       labels(n)[0] AS type,
                       properties(n) AS props
            """, node_id=node_id)

            record = result.single()
            if record:
                node_data = {
                    "id": record["id"],
                    "type": record["type"],
                    "properties": dict(record["props"])
                }

            result = session.run("""
                MATCH (n)-[r]-(neighbor)
                WHERE id(n) = $node_id
                RETURN id(neighbor) AS id,
                       labels(neighbor)[0] AS type,
                       COALESCE(neighbor.name, 'unnamed') AS name,
                       type(r) AS relationship
                LIMIT 50
            """, node_id=node_id)

            for record in result:
                neighbors.append({
                    "id": record["id"],
                    "type": record["type"],
                    "name": record["name"],
                    "relationship": record["relationship"]
                })

        driver.close()

        return jsonify({"node": node_data, "neighbors": neighbors})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ============================================================
# API ROUTES - METRICS
# ============================================================
@app.route("/api/metrics/summary")
def metrics_summary():
    """Get Prometheus metrics summary."""
    metrics = load_json("prometheus_metrics.json")
    if metrics:
        summary = {}
        for key, value in metrics.items():
            summary[key] = len(value) if isinstance(value, list) else 0
        return jsonify(summary)
    return jsonify({"error": "Metrics not found"}), 200


# ============================================================
# API ROUTES - REMEDIATION (PHASE 9)
# ============================================================
@app.route("/api/remediation/rules")
def remediation_rules():
    """Get all available remediation rules."""
    try:
        engine = RemediationEngine()
        return jsonify({
            "total": len(engine.list_available_rules()),
            "rules": engine.list_available_rules()
        })
    except Exception as e:
        return jsonify({"error": str(e), "rules": []}), 200


@app.route("/api/remediation/analyze", methods=["POST"])
def remediation_analyze():
    """Analyze an issue and suggest a fix."""
    try:
        data = request.get_json()
        issue_type = data.get("issue_type", "")
        pod_name = data.get("pod_name")
        namespace = data.get("namespace", "default")

        engine = RemediationEngine()
        analysis = engine.analyze_issue(issue_type, pod_name, namespace)
        return jsonify(analysis)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/remediation/apply", methods=["POST"])
def remediation_apply():
    """Apply a fix for an issue."""
    try:
        data = request.get_json()
        issue_type = data.get("issue_type", "")
        pod_name = data.get("pod_name")
        namespace = data.get("namespace", "default")
        deployment = data.get("deployment")
        container = data.get("container")
        dry_run = data.get("dry_run", True)

        engine = RemediationEngine()
        result = engine.apply_fix(
            issue_type=issue_type,
            pod_name=pod_name,
            namespace=namespace,
            deployment=deployment,
            container=container,
            dry_run=dry_run
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/remediation/history")
def remediation_history():
    """Get remediation history."""
    try:
        engine = RemediationEngine()
        history = engine.get_history(limit=50)
        return jsonify({"total": len(history), "history": history})
    except Exception as e:
        return jsonify({"error": str(e), "history": []}), 200


@app.route("/api/remediation/backups")
def remediation_backups():
    """List available backups."""
    try:
        engine = RemediationEngine()
        backups = engine.list_backups()
        return jsonify({"total": len(backups), "backups": backups})
    except Exception as e:
        return jsonify({"error": str(e), "backups": []}), 200


# ============================================================
# MAIN
# ============================================================
if __name__ == "__main__":
    print("=" * 60)
    print("🚀 STARTING KUBEGUARDIAN AI DASHBOARD")
    print("=" * 60)
    
    # Initialize user database
    init_user_db()
    
    print(f"📁 Data directory: {DATA_DIR}")
    print(f"🌐 Dashboard: http://localhost:5001")
    print(f"🔐 Login: http://localhost:5001/login")
    print(f"📊 API: http://localhost:5001/api/health")
    print("=" * 60)

    app.run(host="0.0.0.0", port=5001, debug=True)