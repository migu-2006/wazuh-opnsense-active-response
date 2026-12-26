# Wazuh + OPNsense Active Response

[![tests](https://github.com/migu-2006/wazuh-opnsense-active-response/actions/workflows/tests.yml/badge.svg)](https://github.com/migu-2006/wazuh-opnsense-active-response/actions/workflows/tests.yml)

Someone tries to guess a server's SSH password. This project notices the attack and
blocks the attacker at the firewall, with nobody at the keyboard. When the timeout
ends, it removes the block.

It connects two open-source tools:

- **[Wazuh](https://wazuh.com)** reads the server's logs and detects the attack.
- **[OPNsense](https://opnsense.org)** is the firewall that stops the attacker.

The Python script in this repository is the link between them.

## How it works

```mermaid
flowchart LR
    K["Attacker<br/>Kali Linux<br/>192.168.100.5"]
    F["Firewall<br/>OPNsense<br/>192.168.100.32 / 10.10.99.1"]
    W["SSH server + Wazuh manager<br/>10.10.99.10"]
    K -- "1. SSH password guessing" --> F
    F -- "2. port 22 forwarded" --> W
    W -- "3. attack detected:<br/>script calls the HTTPS API" --> F
    F -. "4. new connections blocked" .-x K
```

This is the VirtualBox lab where the project was tested. The Wazuh manager is also the
SSH server under attack.

1. The attacker tries many SSH passwords.
2. Wazuh sees the failed logins and raises a brute-force alert (rule 5763 or 5712).
3. Wazuh runs `opnsense-block.py`, which adds the attacker's IP to a blocklist on
   OPNsense.
4. OPNsense drops new connections from that IP. After the timeout, Wazuh runs the
   script again to remove it.

## Tested in the lab

With the timeout set to 60 seconds, the attack from Kali gave this result:

| Time | What happened |
|---|---|
| 23:35:08 | Attack detected, `192.168.100.5` added to the blocklist |
| 23:36:08 | `192.168.100.5` removed from the blocklist |

A connection test from Kali (`nc` to port 22) while its IP was blocked failed with
`connection timed out`, so the firewall really does stop the traffic.

![Active response log on the Wazuh manager](docs/active-response-log.png)

The last two lines come from the current script. The lines above them come from the
first version and show two of the problems described below.

## Lessons learned

- **"HTTP 200" does not mean "blocked".** OPNsense answers `HTTP 200` even when a change
  fails. The first version logged that as success. The script now looks for
  `status == "done"` in the response.
- **Automatic blocking can lock out the administrator.** At 22:06 the first version
  blocked `10.10.10.50`, the lab's own admin workstation. The whitelist now accepts
  whole subnets, and the example config includes the admin network.
- **Order matters.** If Wazuh registers the timeout before the block succeeds, a failed
  block is not retried while the timeout runs. The script blocks first and registers
  second, so the next alert tries again.
- **A slow firewall must not stop everything else.** Wazuh runs these scripts one at a
  time. Each API call has a 3-second timeout and at most 3 attempts.
- **The API key needs protection.** It lives in a file only root can read, and is sent
  only over HTTPS to a firewall whose certificate is trusted.

## Requirements

- Wazuh manager 4.x with Python 3.6 or newer
- OPNsense, with its API reachable from the manager
- Traffic from the attacker to the SSH target must pass **through** OPNsense. If both
  are on the same subnet, the firewall never sees it and cannot block it.

## Setup

### 1. OPNsense

1. In **Firewall > Aliases**, create `WAZUH_BLOCKLIST` with type
   **External (advanced)**. Set **Expire** to longer than the Wazuh timeout, so
   an entry is still removed if an unblock request fails.
2. Add a firewall rule with action **Block** and source `WAZUH_BLOCKLIST`, on the
   interface where the attacks arrive. Place it above the rules that allow SSH.
3. Create a dedicated user that has only the alias privilege, and generate an API key
   for it. Do not use a root key.
4. Export the web interface certificate, or the certificate of the CA that signed it.
   The `url` in the script's config must use a name listed in the certificate's SAN.
   The default self-signed certificate lists only `OPNsense.internal`, not the IP.

### 2. Wazuh manager

Copy the repository and the CA certificate (as `opnsense-ca.pem`) to the manager, then
run this from the repository folder:

```bash
sudo install -o root -g wazuh -m 750 opnsense-block.py /var/ossec/active-response/bin/
sudo install -o root -g root -m 600 config/opnsense-ar.example.json /var/ossec/etc/opnsense-ar.json
sudo install -o root -g root -m 644 opnsense-ca.pem /var/ossec/etc/opnsense-ca.pem
```

If the manager cannot resolve the name in the certificate, map it to the firewall's IP:

```bash
echo "10.10.99.1 OPNsense.internal" | sudo tee -a /etc/hosts
```

Edit `/var/ossec/etc/opnsense-ar.json`: set the URL, key, secret and whitelist.
Whitelist the manager, the firewall, your admin workstation, DNS servers and VPN
addresses, so an alert can never lock you out.

Merge [`config/ossec.conf.example.xml`](config/ossec.conf.example.xml) into
`/var/ossec/etc/ossec.conf`, then restart the manager:

```bash
sudo systemctl restart wazuh-manager
```

## Check that it works

1. Follow the log on the manager:
   `sudo tail -f /var/ossec/logs/active-responses.log`
2. From a test machine, cause repeated failed SSH logins. Expect `add <ip> -> done`.
3. While the IP is blocked, run `nc -vz -w 5 <target> 22` from that machine. It should
   fail, and **Firewall > Log Files > Live View** should show the block if logging
   is enabled on the rule.
4. After the timeout, expect `delete <ip> -> done`, and SSH should connect again.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The tests need `openssl`. They run the script against a local HTTPS server that imitates
OPNsense and a simulated Wazuh `execd`, not against a real firewall.

## Limitations

- Connections that are already open can survive a block, because adding an address to
  an alias does not clear existing firewall states.
- Wazuh does not retry a failed unblock. The alias **Expire** setting covers this case.

## License

[MIT](LICENSE)
