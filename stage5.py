"""Демонстрация туннеля на независимых процессах с реальным отказом."""
import argparse
import hashlib
import json
import shutil
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from demo import ROOT, Worker, require, converge
from wire import CFG


def experiment(nodes, data, message, count):
    source, dest = nodes[:2]
    names = {node.id: f"N{i:02}" for i, node in enumerate(nodes)}

    def route(result):
        path = result["route"]
        require(path[0] == source.id and path[-1] == dest.id and len(path) == len(set(path))
                and len(path) == CFG["relay_count"] + 2, "Ошибка маршрута")
        return " → ".join(names[x] for x in path)

    data["publication"] = dest.call("publish")
    require(data["publication"]["ok"], "Ошибка публикации адреса")
    first = data["build"] = source.call("build", target=dest.id, capture=True)
    print("Туннель", route(first), first["tls"], first["build_ms"], "мс")
    marker = data["marker"] = "P2P-" + uuid.uuid4().hex
    initial = data["first"] = source.call("send", text=marker)
    require(initial["status"] == "received", "Нет APP_ACK")
    samples = data["active"] = []
    for i in range(count):
        result = source.call("send", text=f"{message} [{i+1}]")
        require(result["tunnel_id"] == first["tunnel_id"] and result["status"] == "received",
                "Изменился активный туннель")
        samples.append(result)
    print("Получено подтверждений по действующему туннелю:", count)
    stopped = next(n for n in nodes if n.id == first["route"][1])
    data["stopped"] = stopped.id
    started = time.monotonic()
    stopped.process.kill()
    stopped.process.wait()
    restored = data["restored"] = source.call("send", text=message)
    data["recovery_ms"] = round((time.monotonic()-started)*1000, 3)
    require(stopped.id not in restored["route"] and restored["tunnel_id"] != first["tunnel_id"]
            and restored["status"] == "received", "Нет восстановления")
    print("После остановки", names[stopped.id], "маршрут", route(restored), data["recovery_ms"], "мс")
    repeat = data["repeat"] = source.call("send", text=marker, message_id=initial["message_id"])
    inbox = dest.call("history")["messages"]
    expected = [initial, *samples, restored]
    require(repeat["status"] == "duplicate" and [m["message_id"] for m in inbox] ==
            [m["message_id"] for m in expected] and inbox[-1]["text"] == message
            and inbox[0]["text"] == marker, "Ошибка истории или повтора")
    data["received"] = len(inbox)
    require(not any(n.call("history")["messages"] for n in nodes
                    if n not in (source, dest, stopped)), "Текст попал в историю посредника")
    print("Получатель:", inbox[-1]["text"], "| Повтор:", repeat["status"])
    data["closed"] = source.call("close")
    require(data["closed"]["state"] == "DEAD", "Туннель не закрыт")


def main():
    sys.stdout.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootstrap", choices=["star", "ring"], default="star")
    parser.add_argument("--text", default="Привет из туннеля")
    parser.add_argument("--count", type=int, default=30)
    args = parser.parse_args()
    if args.count < 1:
        parser.error("Нужен хотя бы один обмен")
    out = ROOT/"results"/("stage5_"+uuid.uuid4().hex[:12])
    out.mkdir(parents=True)
    print(out, flush=True)
    sources = b"".join(p.name.encode()+b"\0"+p.read_bytes() for p in sorted(ROOT.glob("*.py")))
    data = dict(start_utc=datetime.now(timezone.utc).isoformat(), clock="monotonic",
                config=CFG, python=sys.version, source_sha256=hashlib.sha256(sources).hexdigest(),
                seed=None, netem=None, bootstrap=args.bootstrap, nodes={}, edges=[], passed=False)
    nodes = []
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        try:
            for i in range(CFG["nodes"]):
                node = Worker(root/f"N{i:02}")
                nodes.append(node)
                data["nodes"][f"N{i:02}"] = node.id
            for i, node in enumerate(nodes):
                if not i and args.bootstrap == "star":
                    continue
                seed = nodes[0 if args.bootstrap == "star" else i-1]
                node.call("join", addr=seed.peer["addr"], expected=seed.id)
                data["edges"].append([node.id, seed.id])
            data["convergence"] = converge(nodes)
            experiment(nodes, data, args.text, args.count)
            pcap = (root/"N00"/"inner.pcap").read_bytes()
            require(len(pcap) > 500 and data["marker"].encode() not in pcap, "Ошибка экспорта TLS")
            data["marker_visible"] = False
            for case in ("build", "restored"):
                path = data[case]["route"]
                for i, peer in enumerate(path[1:-1], 1):
                    name = next(k for k, v in data["nodes"].items() if v == peer)
                    events = (root/name/"events.jsonl").read_bytes().splitlines()
                    hops = [e for e in map(json.loads, events) if e.get("operation") == "FORWARD"
                            and e["tunnel_id"] == data[case]["tunnel_id"]]
                    require(len(hops) >= 3 and all(e["previous"] == path[i-1] and e["next"] == path[i+1]
                                                 for e in hops), "Нет подтверждения перехода")
            data["passed"] = True
            print("Этап 5 OK")
        finally:
            for node in nodes:
                node.close()
            for folder in root.iterdir():
                for name in ("events.jsonl", "history.jsonl", "stderr.log", "inner.pcap"):
                    if (folder/name).exists():
                        shutil.copyfile(folder/name, out/(folder.name+"_"+name))
            (out/"run.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), "utf-8")


if __name__ == "__main__":
    main()
