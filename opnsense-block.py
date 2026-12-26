#!/usr/bin/env python3
"""Wazuh 4.x active response: block and unblock IPs through an OPNsense alias."""
import base64
import ipaddress
import json
import os
import ssl
import sys
import time
import urllib.request

CONF = os.environ.get("OPNSENSE_AR_CONF", "/var/ossec/etc/opnsense-ar.json")
LOG = os.environ.get("OPNSENSE_AR_LOG", "/var/ossec/logs/active-responses.log")
ATTEMPTS = 3
TIMEOUT = 3  # seconds; execd runs scripts one at a time, so never hang


def log(msg):
    msg = msg.replace("\n", " ").replace("\r", " ")
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] opnsense-block: {msg}\n")


def parse_ip(raw):
    ip = ipaddress.ip_address(raw)
    return getattr(ip, "ipv4_mapped", None) or ip  # ::ffff:1.2.3.4 -> 1.2.3.4


def call_opnsense(conf, action, ip):
    """Return True only if OPNsense confirms the change in the response body.

    The API also answers HTTP 200 when the operation fails.
    """
    if not conf["url"].startswith("https://"):
        raise ValueError("url must use https, the API key is sent with each request")
    token = base64.b64encode(f"{conf['key']}:{conf['secret']}".encode()).decode()
    ctx = ssl.create_default_context(cafile=conf["cafile"])
    for attempt in range(1, ATTEMPTS + 1):
        req = urllib.request.Request(
            f"{conf['url']}/api/firewall/alias_util/{action}/{conf['alias']}",
            data=json.dumps({"address": str(ip)}).encode(),
            method="POST",
            headers={"Authorization": f"Basic {token}",
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as r:
                status = json.loads(r.read()).get("status")
            if status == "done":
                log(f"{action} {ip} -> done")
                return True
            err = f"status={status}"
        except Exception as e:
            err = repr(e)
        log(f"ERROR {action} {ip} attempt {attempt}/{ATTEMPTS}: {err}")
        if attempt < ATTEMPTS:
            time.sleep(1)
    return False


def main():
    # execd keeps stdin open for the handshake: readline(), not read().
    msg = json.loads(sys.stdin.readline())
    command = msg["command"]
    data = msg["parameters"]["alert"].get("data", {})
    ip = parse_ip(data.get("srcip") or data.get("src_ip"))  # src_ip = Suricata
    with open(CONF, encoding="utf-8") as f:
        conf = json.load(f)

    if command == "delete":
        return 0 if call_opnsense(conf, "delete", ip) else 1
    if command != "add":
        raise ValueError(f"unknown command {command!r}")

    if any(ip in ipaddress.ip_network(n) for n in conf["whitelist"]):
        log(f"SKIP {ip} (whitelisted)")
        return 0

    # Block first, register the timeout second. If the API call fails, execd
    # does not remember the IP and the next alert tries again.
    if not call_opnsense(conf, "add", ip):
        return 1
    print(json.dumps({"version": 1,
                      "origin": {"name": "opnsense-block", "module": "active-response"},
                      "command": "check_keys",
                      "parameters": {"keys": [str(ip)]}}), flush=True)
    sys.stdin.readline()  # continue = new timeout, abort = existing one extended
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        log(f"ERROR {e!r}")
        sys.exit(1)
