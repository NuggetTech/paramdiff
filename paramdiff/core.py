from __future__ import annotations

import difflib
import random
import string
import time
import urllib.parse
from dataclasses import dataclass

import requests


@dataclass
class Finding:
    url: str
    injected_param: str
    marker: str
    status: int
    reflected_in_body: bool
    reflected_in_headers: list[str]
    body_similarity: float


def rand_marker(prefix: str = "PD") -> str:
    tail = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(8))
    return f"{prefix}-{tail}"


def add_or_replace_param(url: str, param: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    q = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    q[param] = [value]
    new_query = urllib.parse.urlencode(q, doseq=True)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))


def similarity(a: str, b: str) -> float:
    return difflib.SequenceMatcher(a=a, b=b).ratio()


def request_url(session: requests.Session, url: str, timeout: float = 10.0) -> tuple[int, dict[str, str], str]:
    r = session.get(url, timeout=timeout, allow_redirects=True, headers={"User-Agent": "paramdiff/0.1"})
    # normalize headers to plain dict[str,str]
    headers = {k: v for k, v in r.headers.items()}
    return r.status_code, headers, r.text or ""


def scan_one(
    session: requests.Session,
    url: str,
    param: str,
    delay_s: float = 0.0,
    timeout: float = 10.0,
) -> Finding:
    marker = rand_marker()

    base_status, base_headers, base_body = request_url(session, url, timeout=timeout)

    mutated = add_or_replace_param(url, param, marker)
    if delay_s:
        time.sleep(delay_s)
    mut_status, mut_headers, mut_body = request_url(session, mutated, timeout=timeout)

    # reflection checks
    reflected_headers = [k for k, v in mut_headers.items() if marker in (v or "")]
    reflected_body = marker in (mut_body or "")

    sim = similarity(base_body, mut_body)

    return Finding(
        url=mutated,
        injected_param=param,
        marker=marker,
        status=mut_status,
        reflected_in_body=reflected_body,
        reflected_in_headers=reflected_headers,
        body_similarity=sim,
    )
