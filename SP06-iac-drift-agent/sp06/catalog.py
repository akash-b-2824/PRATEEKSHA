"""Approved-module + runbook RAG corpus (local TF-IDF; pgvector is the production swap)."""
from __future__ import annotations

import json
import math
import re
from collections import Counter

from .config import ROOT

_TOKEN = re.compile(r"[a-z0-9]+")


def tokenize(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


class Corpus:
    def __init__(self, path=None):
        data = json.loads((path or ROOT / "catalog" / "corpus.json").read_text())
        self.docs = data["modules"] + data["runbooks"]
        self._tokens = [tokenize(d["title"] + " " + d["text"]) for d in self.docs]
        n = len(self.docs)
        df = Counter(t for toks in self._tokens for t in set(toks))
        self._idf = {t: math.log((n + 1) / (c + 1)) + 1 for t, c in df.items()}
        self._vecs = [self._vec(t) for t in self._tokens]

    def _vec(self, toks):
        tf = Counter(toks)
        v = {t: c * self._idf.get(t, 1.0) for t, c in tf.items()}
        norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
        return {t: x / norm for t, x in v.items()}

    def search(self, query: str, kind: str | None = None, k: int = 3) -> list[dict]:
        q = self._vec(tokenize(query))
        out = []
        for d, v in zip(self.docs, self._vecs):
            if kind and d["kind"] != kind:
                continue
            score = sum(w * v.get(t, 0.0) for t, w in q.items())
            out.append({"score": round(score, 4), "doc": d})
        out.sort(key=lambda r: -r["score"])
        return out[:k]
