"""Ограниченные корзины. Первый контакт корзины проверяется перед вытеснением."""
import asyncio
from collections import defaultdict
from wire import CFG


def distance(left, right):
    return int(left, 16) ^ int(right, 16)


def nearest(peers, target):
    return sorted(peers, key=lambda peer: distance(peer["id"], target))


class Routing:
    def __init__(self, own_id):
        self.own_id = own_id
        self.buckets = defaultdict(dict)
        self.locks = defaultdict(asyncio.Lock)

    def contacts(self):
        return [peer for bucket in self.buckets.values() for peer in bucket.values()]

    async def learn(self, peer, alive):
        number = distance(self.own_id, peer["id"]).bit_length() - 1
        if number < 0:
            return
        async with self.locks[number]:
            bucket = self.buckets[number]
            if peer["id"] in bucket:
                del bucket[peer["id"]]
            elif len(bucket) >= CFG["k"]:
                oldest = next(iter(bucket))
                if await alive(bucket[oldest]):
                    bucket[oldest] = bucket.pop(oldest)
                    return
                del bucket[oldest]
            bucket[peer["id"]] = peer
