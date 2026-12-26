# Wazuh + OPNsense Active Response

Automatically blocks SSH brute-force sources on an OPNsense firewall when Wazuh
detects them, and unblocks them after a timeout.

```
SSH target --logs--> Wazuh manager --rule 5763/5712--> opnsense-block.py
                                                             |
Attacker --X-- OPNsense <--HTTPS API: alias add/delete-------+
```

## What the script handles

- **False success:** the OPNsense API returns HTTP 200 even when a change fails, so
  the script checks for `status == "done"` in the response body.
- **Failed blocks:** it blocks first and registers the timeout with Wazuh second. If
  the API call fails, the next alert tries again.
- **Slow firewall:** each API call has a 3-second timeout and at most 3 attempts.
  Wazuh runs these scripts one at a time, so a hung call would delay every response.
- **Credentials:** the API key lives in a root-only file, and the script sends it only
  over HTTPS to a host whose certificate it trusts.
- **Whitelist:** accepts single addresses and subnets.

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

The full flow was also tested by hand in a VirtualBox lab, with a 60-second timeout: a
brute-force attempt from Kali was detected, new SSH connections from it timed out while
it was blocked, and the address was removed from the alias after 60 seconds.

## Limitations

- Connections that are already open can survive a block, because adding an address to
  an alias does not clear existing firewall states.
- Wazuh does not retry a failed unblock. The alias **Expire** setting covers this case.

## License

[MIT](LICENSE)
