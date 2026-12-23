"""Графики этапа 8. Читаем серию этапа 6 без изменения исходных данных."""
import argparse
import csv
import json
from pathlib import Path
import statistics as st
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import ListedColormap

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from test_stage6 import check_series

COLORS = ("#006C70", "#BC501D")
NAMES = ("Звезда", "Кольцо")
SCHEMES = ("star", "ring")
INK = "#162F49"
plt.rcParams.update({"font.family":"DejaVu Sans", "font.size":10, "text.color":INK,
                     "xtick.color":INK, "ytick.color":INK, "axes.labelcolor":INK,
                     "axes.titleweight":"bold", "axes.titlecolor":INK,
                     "axes.spines.top":False, "axes.spines.right":False,
                     "axes.edgecolor":"#9FB3BD"})


def read(path):
    return json.loads(path.read_text("utf-8"))


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def collect(folder):
    # Длинная таблица сохраняет номер запуска и номер наблюдения внутри запуска.
    result = []
    for pair in range(1, read(folder/"series.json")["pairs"]+1):
        for scheme in SCHEMES:
            path = folder/f"pair_{pair}"/scheme
            d = read(path/"dht"/"run.json")
            t = read(path/"tunnel"/"run.json")
            lookups = d["control"]["lookups"]
            columns = dict(cold_ms=[d["cold_ms"]], build_ms=[t["build"]["build_ms"]],
                           recovery_ms=[t["recovery_ms"]], first_ms=[t["first"]["delay_ms"]],
                           active_ms=[x["delay_ms"] for x in t["active"]],
                           lookup_ms=[x["duration_ms"] for x in lookups],
                           iterations=[x["iterations"] for x in lookups], rpc=[x["rpc"] for x in lookups],
                           success_rate=[sum(x["found"] for x in lookups)/len(lookups)])
            for metric, samples in columns.items():
                for j, value in enumerate(samples, 1):
                    result.append(dict(pair=pair, scheme=scheme, metric=metric, sample=j, value=value))
    return result


def group(rows, metric, scheme, pair=None):
    return [r["value"] for r in rows if r["metric"] == metric and r["scheme"] == scheme
            and (pair is None or r["pair"] == pair)]


def compare(rows):
    # Для серий из 30 наблюдений сравниваем медианы внутри одной пары.
    comparisons = []
    for metric in sorted({r["metric"] for r in rows}):
        for pair in sorted({r["pair"] for r in rows}):
            a, b = [st.median(group(rows, metric, s, pair)) for s in SCHEMES]
            comparisons.append(dict(metric=metric, pair=pair, star=a, ring=b,
                                    star_minus_ring=round(a-b, 6)))
    return comparisons


def save(fig, path):
    fig.savefig(path, dpi=210, bbox_inches="tight", pad_inches=.12, facecolor="white")
    plt.close(fig)


def pairs_chart(data, out):
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.35), layout="constrained")
    for ax, metric, title in zip(axes, ("cold_ms", "recovery_ms"),
                                  ("Сходимость сети", "Восстановление доставки")):
        subset = [r for r in data if r["metric"] == metric]
        for r in subset:
            ax.plot([r["star"], r["ring"]], [r["pair"]]*2, color="#AABDC6", lw=2)
        for scheme, name, color, marker in zip(SCHEMES, NAMES, COLORS, ("o", "D")):
            ax.scatter([r[scheme] for r in subset], [r["pair"] for r in subset],
                       s=55, c=color, marker=marker, label=name, zorder=3, edgecolor="white")
        ax.set_yticks(range(1, len(subset)+1), [f"Пара {x['pair']}" for x in subset])
        ax.set_ylim(len(subset)+.5, .5)
        ax.set_title(title, loc="left")
        ax.set_xlabel("Время, мс")
        ax.grid(axis="x", color="#E3ECEF")
        ax.legend(ncol=2, loc="upper center", bbox_to_anchor=(.5, -.22), frameon=False)
    save(fig, out/"pairs.png")


def distributions(rows, out):
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.55), layout="constrained")
    for ax, metric, title in zip(axes, ("lookup_ms", "active_ms"),
                                  ("Поиск узла", "Сообщение по активному пути")):
        for scheme, name, color, style in zip(SCHEMES, NAMES, COLORS, ("-", "--")):
            v = sorted(group(rows, metric, scheme))
            ax.step([0]+v, [100*i/len(v) for i in range(len(v)+1)], where="post",
                    label=f"{name}, n = {len(v)}", lw=2, color=color, linestyle=style)
        ax.set_title(title, loc="left", fontsize=12)
        ax.set(xlabel="Время, мс", ylabel="Завершено, %", ylim=(0, 104), xlim=(0, None))
        ax.grid(color="#E3ECEF")
        ax.legend(loc="lower right", frameon=False, fontsize=9)
    save(fig, out/"delays.png")


def graphs(folder, out):
    # Строка матрицы — источник, столбец — назначение. Граф DHT ориентированный.
    base = folder/"pair_1"
    star, ring = [read(base/s/"dht"/"run.json") for s in SCHEMES]
    tunnel = read(base/"star"/"tunnel"/"run.json")
    ids = [p["id"] for p in star["nodes"]]
    n = len(ids)
    links = [(ids.index(a), ids.index(b)) for a, buckets in star["control"]["buckets"].items()
             for bucket in buckets.values() for b in bucket]
    full = [(i,j) for i in range(n) for j in range(n) if i != j]
    fig, axes = plt.subplots(2, 2, figsize=(8.4, 7.7), layout="constrained")
    items = [("IP-достижимость¹", full), ("Знакомство • звезда", star["edges"]),
             ("Знакомство • кольцо", ring["edges"]), ("Контакты DHT • звезда", links)]
    for ax, (title, edges) in zip(axes.flat, items):
        matrix = [[0]*n for _ in range(n)]
        for a,b in edges:
            matrix[a][b] = 1
        ax.imshow(matrix, cmap=ListedColormap(["#EDF3F6", COLORS[0]]), vmin=0, vmax=1)
        ax.set_xticks(range(n))
        ax.set_yticks(range(n))
        ax.tick_params(length=0, labelsize=8)
        ax.set_title(f"{title}  ({len(edges)})", loc="left", fontsize=10)
        for i in range(n+1):
            ax.axvline(i-.5, color="white", lw=.65)
            ax.axhline(i-.5, color="white", lw=.65)
    save(fig, out/"graphs.png")
    fig, axes = plt.subplots(2, 1, figsize=(9, 1.65), layout="constrained")
    for ax, key, title in zip(axes, ("build", "restored"), ("До отказа", "После отказа")):
        ax.set(xlim=(-1.5,3.35), ylim=(-.55,.55))
        ax.axis("off")
        ax.text(-1.45,0,title, va="center", weight="bold", fontsize=12)
        for j, node in enumerate(tunnel[key]["route"]):
            if j:
                ax.annotate("", (j-.23,0), (j-.77,0), arrowprops=dict(arrowstyle="->", color=INK,lw=1.6))
            ax.text(j,0,f"N{ids.index(node):02}", ha="center",va="center",color="white",weight="bold",
                    fontsize=12,bbox=dict(boxstyle="round,pad=.5",fc=INK if j in (0,3) else COLORS[0],ec="none"))
    save(fig, out/"routes.png")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("series", type=Path, nargs="?", default=ROOT/"results"/"stage6_d41e38392c9c")
    args = parser.parse_args()
    folder = args.series.resolve()
    check_series(folder)
    out = ROOT/"results"/("stage8_"+folder.name)
    out.mkdir(exist_ok=True, parents=True)
    rows = collect(folder)
    data = compare(rows)
    write_csv(out/"samples.csv", rows)
    write_csv(out/"pairs.csv", data)
    pairs_chart(data, out)
    distributions(rows, out)
    graphs(folder, out)
    print("Этап 8 OK", out)


if __name__ == "__main__":
    main()
