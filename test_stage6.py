"""Проверка результатов без запуска сети. Путь к серии задаётся аргументом."""
import csv
import json
import statistics
import sys
import unittest
from pathlib import Path

from demo import require


def read(path):
    return json.loads(path.read_text("utf-8"))


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as file:
        return list(csv.DictReader(file))


def check_rounds(data):
    a, b = data["convergence"][-2:]
    require(all(x["found"] >= 0.95*x["total"] for x in (a, b)), "Нет сходимости поиска")
    require(abs(a["contacts"]-b["contacts"]) <= 0.1*a["contacts"], "Таблицы ещё меняются")


def check_lookup(x):
    before = sum(x["before"].values(), [])
    require(x["target"] not in before and x["target"] not in x["rounds"][0],
            "Цель известна до поиска")
    require(x["found"] and x["target"] in sum(x["rounds"][1:], []), "Нет ответа цели")
    require(len(x["rounds"]) == x["iterations"] and sum(map(len, x["rounds"])) == x["rpc"],
            "Не совпадают счётчики поиска")


def check_series(out):
    manifest = read(out/"series.json")
    require(manifest["passed"] and read(out/"security.json")["passed"], "Серия не завершена")
    summary = rows(out/"summary.csv")
    require(len(summary) == manifest["pairs"]*2, "Ошибка числа опытов")
    metrics = {}
    seen = set()
    for pair in range(1, manifest["pairs"]+1):
        ids = None
        for scheme in ("star", "ring"):
            folder = out/f"pair_{pair}"/scheme
            d, t = [read(folder/x/"run.json") for x in ("dht", "tunnel")]
            for data in (d, t):
                check_rounds(data)
                require(data["passed"] and data["bootstrap"] == scheme and data["seed"] == 1300+pair
                        and data["source_sha256"] == manifest["source_sha256"], "Разные условия")
                current = [p["id"] for p in data["nodes"]]
                if ids is None:
                    ids = current
                    require(not seen.intersection(ids), "Повтор идентичностей между парами")
                    seen.update(ids)
                require(ids == current and len(set(ids)) == data["config"]["nodes"], "Разные узлы")
                edges = [[i, 0 if scheme == "star" else i-1] for i in range(1, len(ids))]
                if scheme == "ring":
                    edges.append([0, len(ids)-1])
                require(data["edges"] == edges, "Ошибка схемы знакомства")
            lookups = d["control"]["lookups"]
            require(len(lookups) == 30 and len(t["active"]) == 30, "Неполная выборка")
            for x in lookups:
                check_lookup(x)
            require(t["stopped"] in t["build"]["route"][1:-1]
                    and t["stopped"] not in t["restored"]["route"]
                    and t["restored"]["status"] == "received", "Нет восстановления")
            require(all(x["tunnel_id"] == t["build"]["tunnel_id"] and x["status"] == "received"
                        for x in t["active"]), "Ошибка активного туннеля")
            matches = [r for r in summary if r["pair"] == folder.parent.name and r["bootstrap"] == scheme]
            require(len(matches) == 1 and float(matches[0]["cold_ms"]) == d["cold_ms"]
                    and float(matches[0]["recovery_ms"]) == t["recovery_ms"]
                    and int(matches[0]["found"]) == sum(x["found"] for x in lookups), "Ошибка сводки")
            for key, items in dict(cold_ms=[d["cold_ms"]], active_ms=[x["delay_ms"] for x in t["active"]],
                    build_ms=[t["build"]["build_ms"]], first_ms=[t["first"]["delay_ms"]],
                    lookup_ms=[x["duration_ms"] for x in lookups], recovery_ms=[t["recovery_ms"]],
                    iterations=[x["iterations"] for x in lookups], rpc=[x["rpc"] for x in lookups],
                    success_rate=[sum(x["found"] for x in lookups)/len(lookups)]).items():
                metrics.setdefault((scheme, key), []).extend(items)
    for row in rows(out/"statistics.csv"):
        v = metrics.pop((row["bootstrap"], row["metric"]))
        for name, operation in dict(n=len, minimum=min, maximum=max, median=statistics.median,
                                    mean=statistics.mean).items():
            require(float(row[name]) == operation(v), "Ошибка статистики " + row["metric"])
    require(not metrics, "Пропущены метрики")


class SeriesTests(unittest.TestCase):
    def test_change_boundary(self):
        a = dict(found=19, total=20, contacts=100)
        check_rounds(dict(convergence=[a, dict(a, contacts=110)]))
        for bad in (dict(a, contacts=111), dict(a, found=18)):
            with self.assertRaises(RuntimeError):
                check_rounds(dict(convergence=[a, bad]))

    def test_unknown_target(self):
        x = dict(before={"1": ["b"]}, target="c", found=True, rounds=[["b"], ["c"]],
                 iterations=2, rpc=2)
        check_lookup(x)
        for bad in (dict(x, rpc=3), dict(x, before={"1": ["c"]}), dict(x, found=False)):
            with self.assertRaises(RuntimeError):
                check_lookup(bad)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        unittest.main()
    else:
        check_series(Path(sys.argv[1]))
        print("Проверка серии OK")
