# 🔎 ssh-log-analyzer

A blue-team script that reads a Linux `auth.log` and flags **SSH brute-force attacks**. It also catches the scary case: a **successful login from an IP that was just brute-forcing**.

## Features

- Parses `Failed password` / `Accepted password|publickey` / `invalid user` lines from sshd
- Sliding-window detection, by default **≥ 5 failures within 10 minutes**
- Severity levels:
  - `CRITICAL`: the attacker IP later logged in successfully
  - `HIGH`: the burst is 3× the threshold or more
  - `MEDIUM`: anything else over the threshold
- Lists the usernames each IP tried
- Optional JSON report for further processing
- Pure Python standard library, no dependencies

## Usage

```bash
python analyzer.py samples/auth.log
python analyzer.py /var/log/auth.log --threshold 10 --window 5 --json report.json
```

```text
[*] 3 source IPs, 55 failed logins
[*] rule: >= 5 failures within 10 min

[CRITICAL] 198.51.100.7       12 fails (burst 12), 1 users: ubuntu
           !!! successful login as 'ubuntu' after failures - investigate
[HIGH    ] 203.0.113.45       40 fails (burst 40), 6 users: oracle, pi, test, admin, root
```

`samples/auth.log` is a **synthetic** log. It uses only documentation IP ranges (RFC 5737), so no real hosts appear in it.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Ideas / TODO

- [ ] GeoIP lookup for attacker IPs
- [ ] Generate `iptables` / `fail2ban` block rules
- [ ] Support `journalctl` output

## License

MIT
