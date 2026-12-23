"""Парные испытания двух схем знакомства. Запуск из корня проекта."""
import argparse
import hashlib
import json
import platform
import random
import shutil
import statistics
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import cryptography
from demo import (ROOT, Worker, candidate_failure, checks, converge, frames,
                  require, security, storage, table)
from identity import Identity
from stage5 import experiment
from wire import CFG


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), "utf-8")


def revision():
    h = hashlib.sha256()
    for path in sorted(ROOT.glob("*.py")):
        if not path.name.startswith("test_"):
            h.update(path.name.encode() + b"\0" + path.read_bytes())
    return h.hexdigest()


def connect_network(nodes, data):
    # Одинаковый порядок старта. Кольцо замыкаем последним запросом.
    for i in range(1, len(nodes)):
        parent = 0 if data["bootstrap"] == "star" else i - 1
        data["edges"].append([i, parent])
    if data["bootstrap"] == "ring":
        data["edges"].append([0, len(nodes)-1])
    for i, j in data["edges"]:
        nodes[i].call("join", addr=nodes[j].peer["addr"], expected=nodes[j].id)
    for n in nodes:
        n.call("find", key=n.id)


def run(out, keys, scheme, seed, scenario, version):
    out.mkdir(parents=True)
    data = dict(bootstrap=scheme, seed=seed, scenario=scenario, config=CFG, netem=None,
                python=sys.version, system=platform.system(), cryptography=cryptography.__version__,
                clock="monotonic", source_sha256=version, nodes=[], edges=[], passed=False)
    nodes = []
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        # Повторно используем только идентичности. Состояние DHT всегда пустое.
        for i in range(CFG["nodes"]):
            (root/str(i)).mkdir()
            shutil.copy(keys/str(i)/"identity.key", root/str(i)/"identity.key")
        try:
            data["start_utc"] = datetime.now(timezone.utc).isoformat()
            start = time.monotonic()
            for i in range(CFG["nodes"]):
                node = Worker(root/str(i))
                nodes.append(node)
                data["nodes"].append(node.peer)
            connect_network(nodes, data)
            data["convergence_pairs"] = [[i, (i+2) % len(nodes)] for i in range(len(nodes))]
            data["convergence"] = converge(nodes)
            data["cold_ms"] = round(1000*(time.monotonic()-start), 3)
            if scenario == "dht":
                data["control"] = checks(nodes, random.Random(seed))
                frames(nodes, out, data)
                data["storage"] = storage(nodes)
                data["candidate"] = candidate_failure(nodes)
            else:
                experiment(nodes, data, "Контроль доставки", 30)
                stream = (root/"0"/"inner.pcap").read_bytes()
                require(len(stream) > 500 and data["marker"].encode() not in stream, "Ошибка pcap")
                data["marker_visible"] = False
                verify_hops(root, nodes, data)
            data["passed"] = True
        except Exception as exc:
            data["error"] = str(exc)
            raise
        finally:
            for n in nodes:
                n.close()
            for folder in root.iterdir():
                for name in ("events.jsonl", "history.jsonl", "inner.pcap", "stderr.log"):
                    path = folder/name
                    if path.exists() and path.stat().st_size:
                        shutil.copyfile(path, out/f"N{int(folder.name):02}_{name}")
            save(out/"run.json", data)


def verify_hops(root, nodes, data):
    for case in ("build", "restored"):
        path = data[case]["route"]
        for pos, peer in enumerate(path[1:-1], 1):
            index = next(i for i, node in enumerate(nodes) if node.id == peer)
            lines = (root/str(index)/"events.jsonl").read_bytes().splitlines()
            hops = [e for e in map(json.loads, lines) if e.get("operation") == "FORWARD"
                    and e["tunnel_id"] == data[case]["tunnel_id"]]
            require(len(hops) >= 3 and all(e["previous"] == path[pos-1] and e["next"] == path[pos+1]
                                         for e in hops), "Ошибка фактического маршрута")


def summarize(out):
    rows, values = [], {}
    for folder in sorted(out.glob("pair_*/*")):
        def read(scenario):
            data = json.loads((folder/scenario/"run.json").read_text("utf-8"))
            require(data["passed"], "Незавершённый опыт")
            return data
        d, t = read("dht"), read("tunnel")
        scheme = d["bootstrap"]
        lookups = d["control"]["lookups"]
        store = d["storage"]
        active = [x["delay_ms"] for x in t["active"]]
        found = sum(x["found"] for x in lookups)
        rows.append(dict(pair=folder.parent.name, bootstrap=scheme, seed=d["seed"],
                         cold_ms=d["cold_ms"], incomplete=d["control"]["incomplete"],
                         lookups=len(lookups), found=found, success_rate=found/len(lookups),
                         replicas=len(store["publication"]["keepers"]),
                         keeper_ok=store["after_failure"]["found"],
                         seed_node_ok=store["after_seed_node"]["found"],
                         seed_value_ok=store["after_seed_value"]["found"],
                         candidate_ok=d["candidate"]["found"], build_ms=t["build"]["build_ms"],
                         first_ms=t["first"]["delay_ms"], messages=len(active),
                         relay_ok=t["restored"]["status"] == "received",
                         recovery_ms=t["recovery_ms"], duplicate=t["repeat"]["status"]))
        metrics = dict(cold_ms=[d["cold_ms"]], lookup_ms=[x["duration_ms"] for x in lookups],
                       rpc=[x["rpc"] for x in lookups], iterations=[x["iterations"] for x in lookups],
                       success_rate=[found/len(lookups)], build_ms=[t["build"]["build_ms"]],
                       first_ms=[t["first"]["delay_ms"]], active_ms=active,
                       recovery_ms=[t["recovery_ms"]])
        for name, items in metrics.items():
            values.setdefault((scheme, name), []).extend(items)
    require(rows, "Нет результатов")
    table(out, "summary.csv", rows)
    stats = [dict(bootstrap=s, metric=m, n=len(v), minimum=min(v), maximum=max(v),
                  median=statistics.median(v), mean=statistics.mean(v))
             for (s, m), v in sorted(values.items())]
    table(out, "statistics.csv", stats)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="Одна пара вместо пяти")
    parser.add_argument("--summarize", type=Path, help="Пересчитать CSV из каталога серии")
    args = parser.parse_args()
    if args.summarize:
        summarize(args.summarize)
        return
    out = ROOT/"results"/("stage6_"+uuid.uuid4().hex[:12])
    out.mkdir(parents=True)
    print(out, flush=True)
    version = revision()
    total = 1 if args.quick else 5
    manifest = dict(pairs=total, source_sha256=version, passed=False)
    save(out/"series.json", manifest)
    security(out)
    for pair in range(1, total+1):
        with tempfile.TemporaryDirectory() as tmp:
            keys = Path(tmp)
            for i in range(CFG["nodes"]):
                Identity(keys/str(i))
            order = ("star", "ring") if pair % 2 else ("ring", "star")
            for scheme in order:
                for scenario in ("dht", "tunnel"):
                    print(f"{pair}/{total} {scheme} {scenario}", flush=True)
                    run(out/f"pair_{pair}"/scheme/scenario, keys, scheme, 1300+pair, scenario, version)
    summarize(out)
    save(out/"series.json", dict(manifest, passed=True))
    print("Этап 6 OK", out)


if __name__ == "__main__":
    main()
