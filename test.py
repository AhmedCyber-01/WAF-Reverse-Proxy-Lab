#!/usr/bin/env python3
"""Sends normal traffic, attacks and faults through the lab, checks the answers
and the logs, and writes what happened to results.md."""
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from urllib.parse import urlencode

HERE = Path(__file__).resolve().parent
PORTS = {"waf": 8080, "waf-tuned": 8081, "waf-detect": 8082}
RUN = str(int(time.time()))
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
FORM, JSON, XML = "application/x-www-form-urlencoded", "application/json", "application/xml"
KB = "To see the local users, run cat /etc/passwd in a terminal"
rows, failed = [], 0


def compose(*args):
    return subprocess.run(["docker", "compose", *args], cwd=HERE, check=True,
                          capture_output=True, text=True).stdout


def send(test_id, path, query=None, data=None, kind=FORM, waf="waf", agent="Mozilla/5.0"):
    url = f"http://127.0.0.1:{PORTS[waf]}{path}" + (f"?{urlencode(query)}" if query else "")
    if isinstance(data, dict):
        data = json.dumps(data) if kind == JSON else urlencode(data)
    headers = {"Host": "shop.test", "X-Test-Id": f"{RUN}-{test_id}", "User-Agent": agent, "Accept": "*/*"}
    if data:
        headers["Content-Type"] = kind
    request = urllib.request.Request(url, data.encode() if data else None, headers)
    try:
        with OPENER.open(request, timeout=15) as answer:
            return answer.status, answer.read().decode().strip()
    except urllib.error.HTTPError as error:
        return error.code, ""


# group, what, expected status, did the proxy try the app?, request
CASES = [
    ("Normal", "Search", 200, True, dict(path="/search", query={"q": "blue shoes"})),
    ("Normal", "JSON order", 200, True, dict(path="/order", data={"item": "shoes", "qty": 2}, kind=JSON)),
    ("Normal", "XML order", 200, True, dict(path="/order", data="<order><item>shoes</item></order>", kind=XML)),
    ("Attack", "SQL injection", 403, False, dict(path="/search", query={"q": "1' OR '1'='1' -- "})),
    ("Attack", "Cross-site scripting", 403, False, dict(path="/search", query={"q": "<script>alert(1)</script>"})),
    ("Attack", "Path traversal", 403, False, dict(path="/download", query={"file": "../../../../etc/passwd"})),
    ("Attack", "Command injection", 403, False, dict(path="/ping", query={"host": "127.0.0.1; cat /etc/shadow"})),
    ("Attack", "SQL injection inside JSON", 403, False,
     dict(path="/order", data={"item": "1' UNION SELECT password FROM users -- "}, kind=JSON)),
    ("Attack", "SQL injection inside XML", 403, False,
     dict(path="/order", data="<order><item>1' UNION SELECT password FROM users -- </item></order>", kind=XML)),
    ("Attack", "sqlmap scanner", 403, False, dict(path="/", agent="sqlmap/1.8")),
    ("Detection only", "SQL injection", 200, True,
     dict(path="/search", query={"q": "1' OR '1'='1' -- "}, waf="waf-detect")),
    ("False positive", "Help article, before tuning", 403, False, dict(path="/kb", data={"article": KB})),
    ("False positive", "Help article, after tuning", 200, True,
     dict(path="/kb", data={"article": KB}, waf="waf-tuned")),
    ("False positive", "Script in the article, after tuning", 403, False,
     dict(path="/kb", data={"article": "<script>alert(1)</script>"}, waf="waf-tuned")),
    ("False positive", "Same text in another field, after tuning", 403, False,
     dict(path="/kb", data={"title": KB}, waf="waf-tuned")),
    ("False positive", "Same text on another page, after tuning", 403, False,
     dict(path="/search", data={"article": KB}, waf="waf-tuned")),
    ("Fault", "App crashes", 500, True, dict(path="/error")),
    ("Fault", "Proxy uses the wrong port", 502, True, dict(path="/wrong-port")),
    ("Fault", "App says it is busy", 503, True, dict(path="/busy")),
    ("Fault", "Proxy is in maintenance", 503, False, dict(path="/maintenance")),
    ("Fault", "App is too slow", 504, True, dict(path="/slow")),
]


def check(what, passed, detail=""):
    global failed
    failed += not passed
    print(f"{'PASS' if passed else 'FAIL'}  {what}{'  ' + detail if detail else ''}")


def read_logs():
    """Returns {test id: access log fields} and {test id: rule numbers that matched}."""
    access, rules = {}, {}
    for line in compose("logs", "--no-log-prefix", *PORTS).splitlines():
        if line.startswith(f"id={RUN}-"):
            found = re.match(r"id=\S+?-(\S+) status=(\d+) upstream=(.+?) server=(.+?) time=(\S+)", line)
            access[found[1]] = {"status": found[2], "upstream": found[3], "time": found[5]}
        elif line.startswith("{") and f'"{RUN}-' in line:
            entry = json.loads(line)["transaction"]
            headers = {k.lower(): v for k, v in entry["request"]["headers"].items()}
            numbers = {m["details"]["ruleId"] for m in entry["messages"]}
            # 949/959/980 only add up the score, they don't say what was found
            rules[headers["x-test-id"].split("-", 1)[1]] = sorted(
                n for n in numbers if n[:3] not in ("949", "959", "980"))
    return access, rules


def main():
    for _ in range(60):
        try:
            if all(send("wait", "/", waf=w)[0] == 200 for w in PORTS):
                break
        except OSError:
            pass
        time.sleep(1)
    else:
        sys.exit("The lab is not answering. Is it running? docker compose up -d")

    for _ in range(15):  # Nginx rests a failed server for 5 seconds, so wait for both
        if {send("wait", "/")[1] for _ in range(2)} == {"app1", "app2"}:
            break
        time.sleep(1)

    for number, (*_, request) in enumerate(CASES):
        CASES[number] += (send(number, **request)[0],)
    servers = [send(f"lb{n}", "/")[1] for n in range(6)]
    logins = [send(f"login{n}", "/login")[0] for n in range(6)]
    compose("stop", "-t", "1", "app1")
    try:
        failover = [send(f"down{n}", "/") for n in range(4)]
    finally:
        compose("start", "app1")
    time.sleep(1)
    access, rules = read_logs()

    for number, (group, what, expected, asked, _, status) in enumerate(CASES):
        log, hits = access.get(str(number), {}), rules.get(str(number), [])
        upstream = log.get("upstream", "missing")
        good = status == expected and (upstream not in ("-", "missing")) == asked
        if group in ("Attack", "Detection only") or status == 403:
            good = good and bool(hits)
        check(f"{group}: {what}", good, f"status={status} upstream={upstream}")
        rows.append(f"| {group} | {what} | {status} | {upstream} | {', '.join(hits) or '-'} |")

    check("Load balancing: both servers take turns", servers.count("app1") == servers.count("app2") == 3,
          " ".join(servers))
    check("Rate limit: fast logins get 429", logins[0] == 200 and 429 in logins, " ".join(map(str, logins)))
    check("Failover: app1 is down, users still get 200", failover == [(200, "app2")] * 4,
          " ".join(f"{s}/{n}" for s, n in failover))

    (HERE / "results.md").write_text("\n".join([
        "# Results from my last run", "",
        f"Written by `test.py` on {datetime.now():%d %B %Y at %H:%M}. "
        f"{len(CASES) + 3 - failed} of {len(CASES) + 3} checks passed.", "",
        "**Upstream** is how the request from the proxy to the app server ended. `-` means the proxy or the WAF replied first. "
        "502 and 504 are written by Nginx itself: the app refused the connection, or took too long.", "",
        "| Group | Request | Status | Upstream | WAF rules that matched |", "|---|---|---|---|---|", *rows, "",
        f"- **Load balancing**, six requests: {', '.join(servers)}",
        f"- **Rate limit**, six fast logins: {', '.join(map(str, logins))}",
        f"- **Failover**, four requests with app1 stopped: {', '.join(f'{s} from {n}' for s, n in failover)}", ""]))
    print("\nSaved to results.md")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
