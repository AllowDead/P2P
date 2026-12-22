"""Проверка с реальными таймерами на трёх отдельных процессах."""
import json
import tempfile
import time
from pathlib import Path
from datetime import datetime, timezone

from demo import Worker, ROOT, require
from identity import key_for
from wire import CFG


def run():
    out = ROOT / "results" / ("lifecycle_" + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f"))
    out.mkdir(parents=True)
    data = dict(config=CFG, passed=False, start_utc=datetime.now(timezone.utc).isoformat())
    print(out, flush=True)
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        nodes = []
        try:
            previous = Worker(root/"0")
            old = previous.id
            first = previous.call("issue_once")
            previous.close()
            for i in range(3):
                nodes.append(Worker(root/str(i)))
            a, b, c = nodes
            second = a.call("issue_once")
            data["restart"] = dict(before=old, after=a.id, versions=[first["sequence_number"], second["sequence_number"]])
            require(a.id == old and data["restart"]["versions"] == [1, 2], "Перезапуск")
            for n in (b, c):
                n.call("join", addr=a.peer["addr"], expected=a.id)
            c.call("reject_store", enabled=True)
            b.call("reject_store", enabled=True)
            failed = a.call("publish")
            b.call("reject_store", enabled=False)
            accepted = a.call("publish")
            c.call("reject_store", enabled=False)
            data["quorum"] = [failed, accepted]
            require(not failed["ok"] and len(failed["keepers"]) == 1, "Ложный успех STORE")
            require(accepted["ok"] and len(accepted["keepers"]) == 2, "Нет успеха при 2/3")
            # B публикует другую запись единожды, её срок не продлевается.
            rec = b.call("issue_once")
            require(b.call("store_once", peer=a.peer, record=rec)["ok"], "STORE")
            def read(owner):
                return c.call("find", key=key_for(owner.id), values=True)
            data["ttl_before"] = read(b)
            require(data["ttl_before"]["record"] == rec, "Нет записи до TTL")
            print("Restart OK, STORE 1/3 rejected, 2/3 accepted. Waiting for republish...", flush=True)
            time.sleep(CFG["republish"] + 1)
            data["republish"] = read(a)
            require(data["republish"]["record"]["sequence_number"] > accepted["sequence"], "Нет обновления")
            print("Republish OK. Waiting for TTL...", flush=True)
            time.sleep(max(0, rec["expires_at"] - time.time() + .2))
            after = data["ttl_after"] = read(b)
            require(not after["found"] and not after["errors"] and a.id in sum(after["rounds"], []), "TTL")
            require(all('"REFRESH"' in (root/str(i)/"events.jsonl").read_text() for i in range(3)), "refresh")
            data.update(passed=True, refresh=True, checked_at=time.time())
            print("TTL, refresh OK")
        finally:
            for n in nodes:
                n.close()
            for f in root.glob("*/*"):
                if f.name in ("events.jsonl", "stderr.log"):
                    (out/(f.parent.name+"_"+f.name)).write_bytes(f.read_bytes())
            (out/"lifecycle.json").write_text(json.dumps(data, indent=2), "utf-8")


if __name__ == "__main__":
    run()
