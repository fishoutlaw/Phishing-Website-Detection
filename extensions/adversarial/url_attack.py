"""
Realistic URL-rewriting evasion attack (works on real URL strings, not on feature values).

Threat model
  The phisher already owns the phishing HOST (registering/aging a new domain costs money and time),
  but can rewrite everything after it - path and query - for free, without changing the page.

Available rewrites (each counts as 1 step of the attacker's budget):
  - drop the query string
  - replace path with "/"
  - copy the path+query of a real legitimate URL (the attacker can copy any public URL pattern)
  - append 1-3 harmless path segments
  - append a typical tracking query (?utm_source=...)
  - delete suspicious words (login, verify, ...) from the path
  - delete '@' and '//' tricks from the path

Greedy black-box search: at every step apply the rewrite that lowers the model's P(phishing) most,
stop when the model says "legitimate".
"""

import re
from urllib.parse import urlparse

import numpy as np

from url_features import SUSPICIOUS_WORDS

PAD_SEGMENTS = ["/news", "/2015/05/11", "/category/home/page"]
PAD_QUERY = "utm_source=google&utm_medium=search&utm_campaign=organic"


def _split(url):
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}", p.path or "/", p.query


def _join(base, path, query):
    if not path.startswith("/"):
        path = "/" + path
    return base + path + (("?" + query) if query else "")


def rewrites(url, legit_tails):
    base, path, query = _split(url)
    out = [
        _join(base, path, ""),
        _join(base, "/", query),
        _join(base, path, PAD_QUERY if not query else query + "&" + PAD_QUERY),
        _join(base, re.sub("|".join(SUSPICIOUS_WORDS), "", path, flags=re.I) or "/", query),
        _join(base, path.replace("@", "").replace("//", "/"), query.replace("@", "")),
    ]
    out += [_join(base, path.rstrip("/") + seg, query) for seg in PAD_SEGMENTS]
    out += [base + tail for tail in legit_tails]
    return list(dict.fromkeys(u for u in out if u != url))


def greedy_url_attack(score_fn, urls, legit_tails, budget):
    """
    score_fn(list_of_urls) -> np.array of P(phishing)
    Returns: n_steps per URL (budget+1 = never evaded), final URLs
    """
    cur = list(urls)
    proba = score_fn(cur)
    n_steps = np.where(proba < 0.5, 0, budget + 1)
    for step in range(1, budget + 1):
        active = [i for i in range(len(cur)) if n_steps[i] > budget]
        if not active:
            break
        cands, owner = [], []
        for i in active:
            r = rewrites(cur[i], legit_tails)
            cands += r
            owner += [i] * len(r)
        if not cands:
            break
        p = score_fn(cands)
        owner = np.array(owner)
        for i in active:
            idx = np.where(owner == i)[0]
            j = idx[np.argmin(p[idx])]
            if p[j] < proba[i]:
                cur[i], proba[i] = cands[j], p[j]
                if proba[i] < 0.5:
                    n_steps[i] = step
    return n_steps, cur
