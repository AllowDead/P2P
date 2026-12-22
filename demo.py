"""Оркестратор знает адреса процессов только для запуска и независимой проверки."""
import time
import argparse
from secure import Authority
CA = Authority()
import csv
import hashlib
import json
import random
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

from wire import CFG

ROOT = Path(__file__).resolve().parent


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class Worker:
    def __init__(self, path):
        CA.provision(path)
        path.mkdir(parents=True, exist_ok=True)
        self.stderr = (path / "stderr.log").open("ab")
        self.process = subprocess.Popen([sys.executable, "-u", str(ROOT / "node.py"), str(path)],
                                        stderr=self.stderr, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        text=True, encoding="utf-8")
        try:
            self.peer = json.loads(self.process.stdout.readline())
        except Exception:
            self.close()
            raise
        self.id = self.peer["id"]

    def call(self, action, **args):
        self.process.stdin.write(json.dumps(dict(args, action=action)) + "\n")
        self.process.stdin.flush()
        result = json.loads(self.process.stdout.readline())
        if "error" in result:
            raise RuntimeError(result["error"])
        return result

    def close(self):
        if not self.process.stdin.closed:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdout.close()
        self.stderr.close()


def converge(nodes):
    # Один и тот же контрольный набор в каждом раунде; в узел передаётся только ID цели.
    pairs = [(a, nodes[(i + 2) % len(nodes)]) for i, a in enumerate(nodes)]
    history = []
    for _ in range(10):
        found = sum(a.call("find", key=b.id)["found"] for a, b in pairs)
        count = sum(sum(map(len, n.call("state").values())) for n in nodes)
        history.append(dict(found=found, total=len(pairs), contacts=count))
        if len(history) >= 2:
            prev = history[-2]
            if (min(prev["found"], found) >= .95 * len(pairs)
                    and abs(count - prev["contacts"]) <= .1 * prev["contacts"]):
                return history
    raise RuntimeError(f"Сеть не достигла сходимости: {history}")


def checks(nodes, rng):
    snapshots = {n.id: n.call("state") for n in nodes}
    counts = [sum(map(len, buckets.values())) for buckets in snapshots.values()]
    limited = sum(size < len(nodes)-1 for size in counts)
    require(limited >= .8*len(nodes), "Слишком много полных таблиц")
    pairs = [(a, b) for a in nodes for b in nodes if a != b]
    rng.shuffle(pairs)
    traces = []
    for a, b in pairs:
        before = a.call("state")
        if any(b.id in bucket for bucket in before.values()):
            continue
        result = a.call("find", key=b.id)
        require(result["found"] and b.id not in result["rounds"][0], "Цель не найдена через посредника")
        traces.append(dict(before=before, **result))
        if len(traces) == 30:
            break
    require(len(traces) == 30, "Недостаточно контрольных пар")
    return dict(buckets=snapshots, incomplete=limited, lookups=traces)


def storage(nodes):
    seed, owner = nodes[:2]
    record = owner.call("publish")
    expected = sorted(nodes, key=lambda n: int(n.id,16) ^ int(record["key"],16))[:CFG["replicas"]]
    require(set(record["keepers"]) == {n.id for n in expected}, "Неверный набор хранителей")
    reader = next(n for n in nodes if n not in [seed, owner] + expected)
    def read():
        result = reader.call("find", key=record["key"], values=True)
        require(result["found"] and result["record"]["node_id"] == owner.id
                and result["record"]["sequence_number"] >= record["sequence"], "Запись не найдена")
        return result
    initial = read()
    stopped = next(n for n in expected if n not in (seed, owner))
    stopped.close()
    after = read()
    seed.close()
    by_id = reader.call("find", key=owner.id)
    require(by_id["found"], "Поиск зависит от bootstrap")
    return dict(publication=record, reader=reader.id, before=initial, stopped=stopped.id,
                after_failure=after, seed=seed.id, after_seed_node=by_id, after_seed_value=read())


def candidate_failure(nodes):
    # После предыдущих отказов выбираем живую пару и живого посредника.
    live = {n.id:n for n in nodes if n.process.poll() is None}
    for source in live.values():
        before = source.call("state")
        known = sum(before.values(), [])
        for target in live:
            if target == source.id or target in known:
                continue
            candidate = min(known, key=lambda x:int(x,16)^int(target,16))
            if candidate not in live:
                continue
            proc = source.process
            print(json.dumps(dict(action="fault_lookup", key=target)), file=proc.stdin, flush=True)
            selected = json.loads(proc.stdout.readline())["candidate"]
            require(selected in live and selected != target, "Неподходящий посредник")
            live[selected].close()
            print("resume", file=proc.stdin, flush=True)
            result = json.loads(proc.stdout.readline())
            require(result["found"] and selected in result["rounds"][0]
                    and any(e[0] == selected for e in result["errors"]), "Отказ посредника")
            return dict(stopped=selected, before=before, **result)
    raise RuntimeError("Не найдена пара для отказа посредника")


def table(out, name, rows):
    with (out / name).open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def export(out, data):
    summary = dict(bootstrap=data["bootstrap"], nodes=len(data["nodes"]), pong=data["stage1"]["pong"])
    if "stage2" in data:
        stage = data["stage2"]
        fields = ("lookup_id", "initiator", "target", "found", "rpc", "iterations", "duration_ms")
        table(out, "lookups.csv", [dict({k:x[k] for k in fields}, errors=json.dumps(x["errors"]),
              rounds=json.dumps(x["rounds"])) for x in stage["lookups"]])
        table(out, "buckets.csv", [dict(node=n, bucket=i, count=len(ids), contacts=" ".join(ids))
              for n, buckets in stage["buckets"].items() for i, ids in buckets.items()])
        summary.update(cold_ms=data["cold_ms"], incomplete=stage["incomplete"],
                       found=sum(x["found"] for x in stage["lookups"]))
    if "stage3" in data:
        s = data["stage3"]
        (out/"replication.json").write_text(json.dumps(s, indent=2), "utf-8")
        summary.update(acks=len(s["publication"]["keepers"]), after_failure=s["after_failure"]["found"],
                       after_seed=s["after_seed_value"]["found"], candidate=data["candidate_failure"]["found"])
    if "stage4" in data:
        summary.update(tls=data["stage4"]["version"], security=data["stage4"]["passed"],
                       marker_visible=data["stage4"]["marker_visible"])
    table(out, "summary.csv", [summary])


def frames(workers, out, data):
    n = workers[1]
    data["stage1"] = workers[0].call("frames", addr=n.peer["addr"], expected=n.id)
    check = data["stage1"]
    pairs = check.pop("pairs")
    check["pairs_file"] = "ping_pong.csv"
    with (out / check["pairs_file"]).open("w", newline="", encoding="utf-8-sig") as file:
        table = csv.DictWriter(file, fieldnames=pairs[0].keys())
        table.writeheader()
        table.writerows(pairs)
    print(f"Этап 1: {len(pairs)}/100 PING / PONG, идентификаторы и эхо совпали.")
    print(f"  ПРИНЯТО: тело {check['max_payload_accepted']} байт, "
          f"весь кадр {check['max_frame_bytes']} байт.")
    print(f"  ОТКЛОНЕНО: заявлено {check['oversize_rejected']} байт, "
          f"после префикса отправлен только заголовок ({check['oversize_bytes_sent']} байта).")
    print("  Журнал 100 пар:", out / check["pairs_file"], flush=True)


def security(out):
    import asyncio
    from stage4_check import run
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        CA.provision(root/"sender")
        receiver = Worker(root/"receiver")
        try:
            return asyncio.run(run(root/"sender", receiver, out))
        finally:
            receiver.close()
            (out/"receiver_stderr.log").write_bytes((root/"receiver"/"stderr.log").read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=int, choices=[1, 2, 3, 4], default=4,
                        help="Выполнить этапы с первого до выбранного")
    parser.add_argument("--bootstrap", choices=["star", "ring"], default="star")
    args = parser.parse_args()
    stamp = datetime.now(timezone.utc)
    out = ROOT / "results" / (stamp.strftime("%Y%m%d_%H%M%S_") + uuid.uuid4().hex[:8])
    out.mkdir(parents=True)
    data = dict(start_utc=stamp.isoformat(), config=CFG, python=sys.version, bootstrap=args.bootstrap,
                passed=False, netem=None, stage=args.stage, seed=13, clock="monotonic", nodes={}, edges=[])
    revision = hashlib.sha256()
    for source in sorted(ROOT.glob("*.py")):
        revision.update(source.name.encode() + b"\0" + source.read_bytes())
    data["source_sha256"] = revision.hexdigest()
    workers = []
    with tempfile.TemporaryDirectory() as state:
        try:
            count = 2 if args.stage == 1 else CFG["nodes"]
            started = time.monotonic()
            for i in range(count):
                n = Worker(Path(state) / str(i))
                workers.append(n)
                data["nodes"][f"N{i:02}"] = n.peer
                if i and args.stage >= 2:
                    seed = workers[0 if args.bootstrap == "star" else i-1]
                    n.call("join", addr=seed.peer["addr"], expected=seed.id)
                    data["edges"].append([n.id, seed.id])
            if args.stage >= 2:
                if args.bootstrap == "ring":
                    workers[0].call("join", addr=workers[-1].peer["addr"], expected=workers[-1].id)
                    data["edges"].append([workers[0].id, workers[-1].id])
                # Самопоиск после того, как все процессы уже запущены.
                for n in workers:
                    n.call("find", key=n.id)
                data["convergence"] = converge(workers)
                data["cold_ms"] = round((time.monotonic()-started)*1000, 3)
            frames(workers, out, data)
            if args.stage >= 2:
                data["stage2"] = checks(workers, random.Random(13))
                print(f"Этап 2: поиск 30/30, неполные таблицы у {data['stage2']['incomplete']}/{count} узлов.")
                print(f"  До сходимости: {len(data['convergence'])} раунда(ов). Подробности: run.json, stage2.lookups.")
            if args.stage >= 3:
                data["stage3"] = storage(workers)
                case = data["stage3"]
                names = {p["id"]: name for name, p in data["nodes"].items()}
                print("Этап 3: запись подтвердили", ", ".join(names[i] for i in case["publication"]["keepers"]))
                print(f"  После остановки {names[case['stopped']]} читатель {names[case['reader']]} "
                      f"получил версию {case['after_failure']['record']['sequence_number']}.")
                print(f"  После остановки bootstrap {names[case['seed']]}: FIND_NODE и FIND_VALUE успешны.")
                data["candidate_failure"] = candidate_failure(workers)
                print("Отказ посредника во время поиска: цель найдена.")
            if args.stage >= 4:
                data["stage4"] = security(out)
                print("Этап 4: TLS 1.3, взаимная аутентификация, replay и отрицательные тесты OK")
            export(out, data)
            data["passed"] = True
        finally:
            for n in workers:
                n.close()
            for source in Path(state).glob("*/stderr.log"):
                (out / ("node_" + source.parent.name + "_stderr.log")).write_bytes(source.read_bytes())
            for source in Path(state).glob("*/events.jsonl"):
                (out / ("node_" + source.parent.name + ".jsonl")).write_bytes(source.read_bytes())
            (out / "run.json").write_text(json.dumps(data, indent=2, ensure_ascii=False), "utf-8")
            print("Результаты:", out)


if __name__ == "__main__":
    main()
