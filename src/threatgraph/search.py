"""BM25 keyword search, small enough to keep in memory."""

import math
import re
from collections import Counter

STOPWORDS = frozenset(
    """a about after all also an and any are as at be been before between both but by can could did
    do does during each for from had has have how i if in into is it its known me more most of on or
    other our over per show so some such tell than that the their them then there these they this
    those through to under up use used uses using was we were what when where which while who whom
    why will with would you your list give find describe explain""".split()
)


def terms(text: str) -> list[str]:
    """Split into lowercase words, keeping IDs such as T1566.001 and CVE-2021-44228 whole."""
    words = re.findall(r"[^\W_]+(?:[.\-'][^\W_]+)*", text.casefold())
    return [_stem(w) for w in words if w not in STOPWORDS]


def _stem(word: str) -> str:
    """Drop a plural or verb ending, so "credentials" finds "credential"."""
    if len(word) > 4 and word.isalpha():
        for ending in ("ing", "ed", "es", "s"):
            if word.endswith(ending) and not word.endswith("ss") and len(word) - len(ending) >= 4:
                return word.removesuffix(ending).removesuffix("e")
        return word.removesuffix("e")
    return word


class Index:
    def __init__(self, texts: dict[str, str], k1: float = 1.5, b: float = 0.75):
        self.k1, self.b = k1, b
        self.lengths: dict[str, int] = {}
        self.postings: dict[str, dict[str, int]] = {}
        for key, text in texts.items():
            words = terms(text)
            self.lengths[key] = len(words)
            for word, count in Counter(words).items():
                self.postings.setdefault(word, {})[key] = count
        self.average = sum(self.lengths.values()) / max(len(self.lengths), 1) or 1

    def scores(self, query: str) -> Counter:
        found: Counter = Counter()
        for word in set(terms(query)):
            posting = self.postings.get(word, {})
            rarity = math.log(1 + (len(self.lengths) - len(posting) + 0.5) / (len(posting) + 0.5))
            for key, count in posting.items():
                length = 1 - self.b + self.b * self.lengths[key] / self.average
                found[key] += rarity * count * (self.k1 + 1) / (count + self.k1 * length)
        return found
