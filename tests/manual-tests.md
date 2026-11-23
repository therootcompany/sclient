# Manual tests

The unit tests cover the machinery with loopback fixtures (`internal/testserver`).
These checks reach what they cannot: real SNI routing, real timings, and ssh's
`ProxyCommand` end to end.

`tests/ssh-smoke.sh` runs the fleet roles automatically from the lists in
`~/.config/agents/`. Below are the same roles as placeholders, plus the
RFC-reserved names whose behavior is guaranteed - run the RFC names as written;
the placeholders stand in for the fleet and must be replaced before use.

## Guaranteed: RFC-reserved names, run as-is

| name | role | run | expect |
|---|---|---|---|
| `example.com` (RFC 2606) | reachable HTTPS, no ssh | `sclient example.com:443 -` | payload relayed, exit 0 |
| `example.com` | ALPN gate | `sclient --ssh-port 22 example.com:443 localhost:3000` | tls 443: negotiated ALPN "h2"; ssh 22: connect timed out; exit 1 |
| `example.invalid` (RFC 2606) | dead name | `sclient --ssh-port 22 example.invalid:443 -` | "no usable server: no such host", named once, exit 1 |
| `192.0.2.1` (RFC 5180) | invariant timeout | `sclient --tcp-timeout 1 192.0.2.1:443 -` | "connect timed out after 1s", exit 1 |

The `192.0.2.0/24` block is unroutable by RFC, so it can only prove timeouts and
phase naming - nothing there can answer an ssh version string. A "plain ssh
host" must be a real machine.

## Placeholders: replace before running

| placeholder | role | real value in | expect |
|---|---|---|---|
| `vms.example.net` | the TLS router itself | `~/.config/agents/tls-routers.tsv` | ssh 22 wins: the router's own ssh; `:443` offers no ssh ALPN |
| `tls-10-11-99-21.vms.example.net` | a guest with a route | `~/.config/agents/tls-router-guests.tsv` | tls wins: SNI + ALPN ssh; `:22` is the router's ssh, refused by the host check |
| `tls-999-999-999-999.vms.example.net` | wildcard name, no route | any made-up guest id | "no usable server"; every candidate indented; exit 1 |
| `192.168.1.101` | plain ssh host, no TLS route | any LAN host running sshd | ssh wins; an undeclared version string is accepted - the host check is opt-in |

## ssh-tls-proxy

The same probe with SSH-only defaults.

| run | expect |
|---|---|
| `ssh -o ProxyCommand='ssh-tls-proxy --ssh-port %p %h:443' example.com` | "no usable server" report, ssh's closing line, ssh exits 255 |
| `ssh-tls-proxy --tcp-timeout 2 --ssh-port 22 example.com:443` (piped) | tls 443 loses the ALPN gate, ssh 22 times out, exit 1 |
| `ssh-tls-proxy --ssh-port 0 example.com:443` | usage error, exit 2 |
| `ssh-tls-proxy --listen 127.0.0.1:2222 example.com:443` | `[listening] ... <= example.com:443`; exit 1 if the port is taken |

## What every case proves

- pipe vs listener: a forwarded port prints `[listening]` and a `[connect]`
  line; a pipe says nothing until it fails, because its stderr is ssh's terminal
- exit codes: 0 on success, 1 on a failed dial or probe
- `--verbose` names every candidate, its version string, and why it lost
- `--stderr <path>` moves the diagnostics without touching the payload
- a `ProxyCommand` session ends with ssh's own closing line, ports tried
