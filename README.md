# WAF and Reverse Proxy Lab

![Nginx](https://img.shields.io/badge/Nginx-reverse_proxy-009639?logo=nginx&logoColor=white)
![ModSecurity](https://img.shields.io/badge/ModSecurity-WAF-C0392B)
![OWASP CRS](https://img.shields.io/badge/OWASP_CRS-4.25-000000?logo=owasp&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)

I'm a recent CS grad moving into security. A web application firewall (WAF) sits in front of a website and blocks attacks, and I wanted a small one of my own that I could attack, break and fix. This lab puts one in front of two small app servers to work through three questions:

1. Does it block common attacks, even inside JSON and XML?
2. What do I do when it blocks a **real user** by mistake?
3. When the site returns an error, is the **proxy** or the **app** at fault?

Everything runs on my own computer with Docker. The ports are closed to the network.

## Setup

```mermaid
flowchart LR
    U["Client<br/>test.py"] --> A & B & C
    subgraph W["Nginx + ModSecurity + OWASP rules"]
        A["8080<br/>blocking"]
        B["8081<br/>blocking, tuned"]
        C["8082<br/>detection only"]
    end
    A & B & C --> P1["app1"] & P2["app2"]
```

The app has no protection of its own, so anything that gets blocked was blocked by the WAF.

## How I run it

It needs Docker with Compose, and Python 3.

```bash
docker compose up -d
python3 test.py
docker compose down
```

`test.py` runs 24 checks in under a minute and writes what happened to `results.md`.

## 1. Blocking attacks

| Request | Status | Rule that explains it |
|---|---|---|
| Normal search, JSON order, XML order | 200 | none |
| SQL injection | 403 | 942100 |
| Cross-site scripting | 403 | 941100 |
| Path traversal to `/etc/passwd` | 403 | 930100 |
| Command injection | 403 | 932160 |
| SQL injection inside JSON | 403 | 942100 |
| SQL injection inside XML | 403 | 942100 |
| sqlmap scanner | 403 | 913100 |

The WAF adds points for each rule that matches, and blocks at 5. One critical match is already 5.

On port 8082 the same SQL injection gets a **200**. Detection-only mode writes the match to the log but lets the request through. That's useful for finding false positives before blocking is switched on, but it protects nothing.

## 2. Fixing a false positive

A help article says: *"To see the local users, run cat /etc/passwd in a terminal"*. It's harmless text, but the WAF returns 403, because rules 930120 and 932160 think it's an attack.

I could switch the WAF off. That would fix the complaint, and remove the protection too. So in [`waf/tuning.conf`](waf/tuning.conf) I made a much smaller exception: skip only the two rules that matched, only for the `article` field, only on `/kb`.

| Request, after tuning | Status |
|---|---|
| The help article | **200** |
| A script in the same field | 403 |
| The same text in a different field | 403 |
| The same text on a different page | 403 |

The last three rows matter most. They show the exception didn't open a wider hole.

**What it costs:** those two rules no longer check that field, so some real command injection could get past the WAF there. The app has to treat the article as plain text.

## 3. Proxy or app?

Users only see an error number. My proxy log adds one field, `upstream`, which is how the request to the app server ended. In this lab, a `-` means the proxy or the WAF replied before the app was asked.

| Status | `upstream` | What happened | Where to look |
|---|---|---|---|
| 403 | `-` | The WAF blocked it | WAF log: which rule, which field |
| 429 | `-` | Too many requests | Rate limit on the proxy |
| 500 | 500 | The app crashed | App logs |
| 502 | 502 | The app refused the connection | Is the app running? Right port? |
| 503 | 503 | The app said it was busy | App load |
| 503 | `-` | The **proxy** said it, the app was never asked | Proxy config, maintenance mode |
| 504 | 504 | The app sent nothing for 2 seconds | Slow app, or timeout too short |

The two 503 rows are my favourite part. They look exactly the same to a user, but one is fixed in the app and the other on the proxy.

For 502 and 504 the number comes from Nginx itself, and its error log gives the reason: `Connection refused` or `upstream timed out`. If Nginx tries a second server, `upstream` shows both, such as `504, 200`.

I read the log with:

```bash
docker compose logs --no-log-prefix waf | grep '^id='
```

## Load balancing

Requests go to app1 and app2 in turn. When `test.py` stops app1, Nginx sends everything to app2 and users still get a 200.

Two Nginx details that this lab depends on:

- **Workers don't share information by default.** Each one keeps its own turn order and its own idea of which servers are healthy, so traffic isn't split evenly. The `zone` line in [`waf/proxy.conf`](waf/proxy.conf) makes them share.
- **A timeout counts as a failure.** One slow page can make Nginx rest a healthy server for a few seconds.

## What this lab doesn't cover

- It uses the lowest rule strictness (paranoia level 1). Higher levels catch more and cause more false positives.
- It's plain HTTP. There is no TLS between the client and the proxy.
- The attacks are well-known examples, not attempts to get around the WAF.
- ModSecurity isn't F5's WAF. The ideas carry over, but the product and its settings are different.
