import matplotlib.pyplot as plt
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# X-axis: Context Depth
context_depth = [0, 1, 2, 3]

# Y-axis: Hallucination Rate (%)
raw_llm_hallucination = [45, 30, 15, 8]       
graphrag_hallucination = [45, 18, 5, 1]       

# --- IEEE Style Setup ---
plt.rcParams.update({
    'font.family': 'serif',
    'font.serif': ['Times New Roman', 'DejaVu Serif'],
    'font.size': 10,
    'axes.labelsize': 10,
    'axes.titlesize': 12
})

fig, ax = plt.subplots(figsize=(5.0, 3.5), dpi=300)

# Plotting the lines
ax.plot(context_depth, raw_llm_hallucination, marker='o', linestyle='--', color='#7f7f7f', 
        linewidth=2, markersize=7, label='Standard LLM (Flat Text)')
ax.plot(context_depth, graphrag_hallucination, marker='s', linestyle='-', color='#2ca02c', 
        linewidth=2.5, markersize=7, label='KubeGuardian (GraphRAG)')

# Highlight the Operational Zone
ax.axvspan(2.8, 3.2, color='#2ca02c', alpha=0.15, label='Operational Zone')

# Labels and Titles
ax.set_xlabel('Topological Context Depth (Graph Hops)', fontweight='bold')
ax.set_ylabel('Hallucination Rate (%)', fontweight='bold')
ax.set_title('LLM Hallucination vs. Graph Context Depth', pad=15)
ax.set_xticks(context_depth)
ax.set_xticklabels(['0\n(Raw Logs)', '1\n(Pod Info)', '2\n(Dependencies)', '3\n(Full Graph)'])

# Annotations
ax.annotate('Baseline Hallucinations', xy=(0, 45), xytext=(0.2, 38),
            arrowprops=dict(facecolor='black', shrink=0.05, width=0.5, headwidth=5),
            fontsize=9, fontweight='bold')

ax.annotate('Near-Zero Hallucination\n(KubeGuardian)', xy=(3, 1), xytext=(1.5, 12),
            arrowprops=dict(facecolor='black', shrink=0.05, width=0.5, headwidth=5),
            fontsize=9, fontweight='bold')

# Grid and Legend
ax.grid(True, linestyle='--', alpha=0.6)
ax.set_ylim(0, 50)
ax.legend(loc='upper right', framealpha=1.0, edgecolor='black', fontsize=8)

plt.tight_layout()
plt.savefig(os.path.join(BASE_DIR, 'fig3_hallucination_tradeoff_final.png'), dpi=300, bbox_inches='tight')
print("✅ Fig 3 saved as 'fig3_hallucination_tradeoff_final.png'")
plt.show()