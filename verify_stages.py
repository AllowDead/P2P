"""Запуск всех проверок с сохранением журналов текущей системы."""
import argparse
import csv
import json
import platform
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from demo import ROOT, table


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--series", action="store_true", help="5 повторов каждой схемы")
    parser.add_argument("--skip-timers", action="store_true", help="Пропустить длительную проверку TTL")
    args = parser.parse_args()
    out = ROOT/"results"/("audit_"+datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f"))
    out.mkdir(parents=True)
    print(out, flush=True)
    def launch(name, *command):
        print(name, flush=True)
        with (out/(name+".txt")).open("w", encoding="utf-8") as log:
            subprocess.run([sys.executable, "-X", "utf8", *command], cwd=ROOT,
                           stdout=log, stderr=subprocess.STDOUT, check=True)
        return (out/(name+".txt")).read_text("utf-8").splitlines()
    launch("tests", "-m", "unittest", "-v")
    rows, stats = [], []
    for scheme in ("star", "ring"):
        cold, rpc, times, iterations = [], [], [], []
        for i in range(5 if args.series else 1):
            lines = launch(f"{scheme}_{i+1}", "demo.py", "--bootstrap", scheme)
            folder = ROOT/"results"/lines[-1].split("Результаты: ", 1)[1].strip()
            data = json.loads((folder/"run.json").read_text("utf-8"))
            with (folder/"summary.csv").open(encoding="utf-8-sig") as file:
                rows.append(dict(folder=folder.name, system=platform.system(), **next(csv.DictReader(file))))
            cold.append(data["cold_ms"])
            for x in data["stage2"]["lookups"]:
                rpc.append(x["rpc"])
                times.append(x["duration_ms"])
                iterations.append(x["iterations"])
            table(out, "summary.csv", rows)
        for key, values in dict(cold_ms=cold, lookup_ms=times, rpc=rpc, iterations=iterations).items():
            stats.append(dict(bootstrap=scheme, metric=key, n=len(values), minimum=min(values),
                              maximum=max(values), median=statistics.median(values), mean=statistics.mean(values)))
    table(out, "statistics.csv", stats)
    if not args.skip_timers:
        launch("timers", "lifecycle.py")
    print("OK", out)


if __name__ == "__main__":
    main()
