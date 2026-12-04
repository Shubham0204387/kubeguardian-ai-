
import numpy as np
import matplotlib.pyplot as plt
from pathlib import Path

# ------------------------------------------------------------
# KubeGuardian AI: Comparative Capability Radar Chart
# ------------------------------------------------------------

OUTPUT_DIR = Path(__file__).resolve().parent

# Capability dimensions (scores are on a 0-10 scale)
categories = [
    "Topology\nAwareness",
    "RCA\nAccuracy",
    "Security\nIntegration",
    "Diagnostic\nSpeed",
    "Self-Healing\nCapability",
]

scores = {
    "K8sGPT [12]": [2, 6, 7, 9, 1],
    "Instana [5]": [5, 7, 2, 8, 7],
    "KubeGuardian AI": [10, 9, 10, 10, 8],
}

# Close each polygon by repeating its first value.
number_of_axes = len(categories)

angles = np.linspace(
    0, 2 * np.pi, number_of_axes, endpoint=False
)

angles_closed = np.concatenate((angles, [angles[0]]))

closed_scores = {
    name: values + [values[0]]
    for name, values in scores.items()
}

# ------------------------------------------------------------
# IEEE-FRIENDLY TYPOGRAPHY
# ------------------------------------------------------------

plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif"],
    "font.size": 9,
    "axes.labelsize": 9,
    "legend.fontsize": 9,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})

# Figure dimensions
fig, ax = plt.subplots(
    figsize=(7.2, 6.4),
    subplot_kw={"polar": True},
    dpi=300,
)

# ------------------------------------------------------------
# COLOR AND LINE STYLES
# ------------------------------------------------------------

styles = {
    "K8sGPT [12]": {
        "color": "#d62728",
        "linestyle": "--",
        "linewidth": 2.0,
        "alpha": 0.045,
    },

    "Instana [5]": {
        "color": "#1f77b4",
        "linestyle": "-.",
        "linewidth": 2.0,
        "alpha": 0.045,
    },

    "KubeGuardian AI": {
        "color": "#2ca02c",
        "linestyle": "-",
        "linewidth": 2.8,
        "alpha": 0.12,
    },
}

# ------------------------------------------------------------
# DRAW COMPARISON SERIES
# ------------------------------------------------------------

for name, values in closed_scores.items():

    style = styles[name]

    ax.plot(
        angles_closed,
        values,
        label=name,
        color=style["color"],
        linestyle=style["linestyle"],
        linewidth=style["linewidth"],
        solid_capstyle="round",
        zorder=3,
    )

    ax.fill(
        angles_closed,
        values,
        color=style["color"],
        alpha=style["alpha"],
        zorder=2,
    )

# ------------------------------------------------------------
# CATEGORY LABELS
# ------------------------------------------------------------

ax.set_xticks(angles)

ax.set_xticklabels(
    categories,
    fontsize=10,
    fontweight="bold",
)

ax.set_theta_direction(1)
ax.set_theta_offset(0)

ax.tick_params(
    axis="x",
    pad=18,
)

# ------------------------------------------------------------
# RADIAL SCALE
# ------------------------------------------------------------

ax.set_ylim(0, 10)

ax.set_yticks([2, 4, 6, 8, 10])

ax.set_yticklabels(
    ["2", "4", "6", "8", "10"],
    fontsize=8,
    color="#666666",
)

ax.set_rlabel_position(45)

# ------------------------------------------------------------
# GRID AND OUTER BOUNDARY
# ------------------------------------------------------------

ax.grid(
    True,
    color="#888888",
    linestyle=":",
    linewidth=0.8,
    alpha=0.9,
)

ax.spines["polar"].set_color("#222222")
ax.spines["polar"].set_linewidth(1.2)

# ------------------------------------------------------------
# VERTICAL LEGEND - BOTTOM LEFT CORNER
# ------------------------------------------------------------

handles, labels = ax.get_legend_handles_labels()

fig.legend(
    handles,
    labels,
    loc="lower left",
    bbox_to_anchor=(0.055, 0.035),
    ncol=1,
    frameon=False,
    handlelength=2.8,
    handletextpad=0.8,
    labelspacing=0.7,
    borderaxespad=0,
)

# ------------------------------------------------------------
# FINAL LAYOUT
# ------------------------------------------------------------

fig.subplots_adjust(
    left=0.13,
    right=0.87,
    top=0.91,
    bottom=0.28,
)

# ------------------------------------------------------------
# SAVE HIGH-RESOLUTION FIGURES
# ------------------------------------------------------------

fig.savefig(
    OUTPUT_DIR / "kubeguardian_radar_ieee.png",
    dpi=600,
    bbox_inches="tight",
    facecolor="white",
)

fig.savefig(
    OUTPUT_DIR / "kubeguardian_radar_ieee.pdf",
    bbox_inches="tight",
    facecolor="white",
)

print("Radar chart generated successfully!")
print("PNG: kubeguardian_radar_ieee.png")
print("PDF: kubeguardian_radar_ieee.pdf")

plt.show()
