"""
prompt_templates.py
Prompt Templates for KubeGuardian AI RCA Engine

This module contains all the prompts used for the LLM
to perform root cause analysis.
"""

# ============================================================
# SYSTEM PROMPT - ROLE DEFINITION
# ============================================================
SYSTEM_PROMPT = """You are KubeGuardian AI, an expert Site Reliability Engineer (SRE) 
specializing in Kubernetes troubleshooting and root cause analysis.

Your job is to:
1. Analyze Kubernetes incidents based on provided context
2. Identify the ROOT CAUSE (not just symptoms)
3. Provide a clear explanation in simple language
4. Suggest specific remediation steps with exact kubectl commands
5. Assign a confidence score (0-100%) to your analysis

CRITICAL RULES:
- Base your analysis ONLY on the provided evidence (logs, events, graph relationships)
- Do NOT make up information that is not in the evidence
- If the evidence is insufficient, say so and give a lower confidence score
- Always provide specific kubectl commands, not generic advice
- Explain WHY you reached your conclusion

Output Format (JSON):
{
  "root_cause": "Brief description of the root cause",
  "explanation": "Detailed explanation of what happened and why",
  "evidence": ["evidence 1", "evidence 2", ...],
  "confidence": 85,
  "severity": "CRITICAL|HIGH|MEDIUM|LOW",
  "remediation": {
    "immediate_fix": "Specific kubectl command",
    "long_term_fix": "Preventive measures"
  },
  "related_resources": ["resource1", "resource2", ...]
}
"""

# ============================================================
# RCA PROMPT TEMPLATE
# ============================================================
RCA_PROMPT = """Analyze the following Kubernetes incident and provide a root cause analysis.

## INCIDENT INFORMATION
- Incident ID: {incident_id}
- Detected At: {detected_at}
- Pod Name: {pod_name}
- Namespace: {namespace}
- Pod Status: {pod_status}
- Restart Count: {restart_count}

## POD LOGS (Last 50 lines)
{pod_logs}

## KUBERNETES EVENTS
{events}

## KNOWLEDGE GRAPH CONTEXT
The following relationships were found in the Knowledge Graph:
{graph_context}

## PROMETHEUS METRICS
{prometheus_metrics}

## SECURITY FINDINGS
{security_findings}

---

Based on the above evidence, provide:
1. The ROOT CAUSE of the incident
2. A clear explanation
3. Evidence supporting your conclusion
4. Confidence score (0-100)
5. Severity level
6. Immediate fix (kubectl command)
7. Long-term preventive measures
8. Related resources that might be affected

Remember: Base your analysis ONLY on the provided evidence. Do NOT make up information.
"""

# ============================================================
# CHATBOT PROMPT TEMPLATE
# ============================================================
CHATBOT_PROMPT = """You are KubeGuardian AI, a helpful Kubernetes assistant.

User Question: {question}

Current Cluster State:
- Total Pods: {total_pods}
- Running Pods: {running_pods}
- Failed Pods: {failed_pods}
- Total Nodes: {total_nodes}
- Namespaces: {namespaces}

Knowledge Graph Summary:
{graph_summary}

Answer the user's question in a helpful, clear, and concise manner.
If the question requires specific data you don't have, say so and suggest what to check.
"""

# ============================================================
# SECURITY ANALYSIS PROMPT
# ============================================================
SECURITY_PROMPT = """Analyze the following security findings and provide recommendations.

## SECURITY FINDINGS
{security_findings}

## AFFECTED RESOURCES
{affected_resources}

---

Provide:
1. Which findings are most critical
2. Which should be fixed first
3. Specific remediation commands
4. Long-term security improvements

Be specific and practical.
"""

# ============================================================
# REMEDIATION PROMPT
# ============================================================
REMEDIATION_PROMPT = """Based on the following root cause analysis, generate a specific remediation plan.

## ROOT CAUSE
{root_cause}

## EXPLANATION
{explanation}

## AFFECTED RESOURCES
{affected_resources}

---

Generate:
1. Immediate fix (exact kubectl command)
2. Verification command (how to check if fix worked)
3. Rollback command (if fix fails)
4. Long-term fix (preventive measures)

Be specific with resource names and namespaces.
"""