"""Gráficos estáticos (PNG) para README e relatórios — dados 100% reais das varreduras."""
from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

INK, INK2, GRID, EMPTY = "#191919", "#666666", "#e6e6e6", "#f3f3f3"
SEQ = LinearSegmentedColormap.from_list("seq", ["#b6d5f8", "#6aabf1", "#257de0", "#1757ac", "#0e3d7e"])
SERIES = ["#9c9c9c", "#257de0"]  # antes (neutro) / depois (azul)

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "text.color": INK,
                     "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
                     "axes.edgecolor": GRID})


def _matrix(ax, m, title, vmax):
    for i, row in enumerate(m):          # i=0 → probabilidade 5
        for j, v in enumerate(row):      # j=0 → impacto 1
            color = EMPTY if v == 0 else SEQ(min(1.0, 0.15 + 0.85 * v / vmax))
            ax.add_patch(plt.Rectangle((j + 0.04, 4 - i + 0.04), 0.92, 0.92, color=color, lw=0))
            if v:
                ax.text(j + 0.5, 4 - i + 0.5, str(v), ha="center", va="center", fontsize=12,
                        fontweight="bold", color="white" if v / vmax > 0.45 else INK)
    ax.set_xlim(0, 5); ax.set_ylim(0, 5); ax.set_aspect("equal")
    ax.set_xticks([x + 0.5 for x in range(5)], [str(x) for x in range(1, 6)])
    ax.set_yticks([y + 0.5 for y in range(5)], [str(y) for y in range(1, 6)])
    ax.set_xlabel("Impacto"); ax.set_ylabel("Probabilidade")
    ax.set_title(title, fontsize=11, color=INK, loc="left")
    for s in ax.spines.values():
        s.set_visible(False)
    ax.tick_params(length=0)


def risk_matrices(before: list, after: list, out: Path, n_before: int, n_after: int):
    vmax = max(max(max(r) for r in before), max(max(r) for r in after), 1)
    fig, axes = plt.subplots(1, 2, figsize=(9, 4.6), dpi=150)
    _matrix(axes[0], before, f"Baseline — {n_before} achados", vmax)
    _matrix(axes[1], after, f"Pós-remediação — {n_after} achados", vmax)
    fig.suptitle("Matriz de riscos (nº de achados por célula)", x=0.02, ha="left", fontsize=13,
                 fontweight="bold", color=INK)
    fig.text(0.02, 0.01, "Risco = Probabilidade × Impacto. Dados das varreduras do lab (empresa fictícia).",
             fontsize=8, color=INK2)
    fig.tight_layout(rect=(0, 0.03, 1, 0.95))
    fig.savefig(out, facecolor="white")
    plt.close(fig)


def score_by_asset(rows: list[dict], out: Path):
    rows = [r for r in rows if r["score_before"] is not None]
    rows.sort(key=lambda r: r["score_before"])
    names = [r["id"] for r in rows]
    fig, ax = plt.subplots(figsize=(9, 0.55 * len(rows) + 1.4), dpi=150)
    h = 0.36
    for k, (key, label) in enumerate([("score_before", "Baseline"), ("score_after", "Pós-remediação")]):
        ys = [i + (h / 2 + 0.02) * (1 if k == 0 else -1) for i in range(len(rows))]
        vals = [r[key] for r in rows]
        ax.barh(ys, vals, height=h, color=SERIES[k], label=label)
        for y, v in zip(ys, vals):
            ax.text(v + 2, y, str(v), va="center", fontsize=8, color=INK2)
    ax.set_yticks(range(len(rows)), names)
    ax.xaxis.grid(True, color=GRID); ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.tick_params(length=0)
    ax.set_xlabel("Soma dos scores de risco do ativo")
    ax.legend(loc="lower right", frameon=False)
    ax.set_title("Exposição por ativo — antes × depois", loc="left", fontsize=13, fontweight="bold", color=INK)
    fig.tight_layout()
    fig.savefig(out, facecolor="white")
    plt.close(fig)
