/*
Package sclient unwraps TLS.

It makes secure remote connections (such as HTTPS) available locally as plain-text connections -
similar to `stunnel` or `openssl s_client`.

There are a variety of reasons that you might want to do that,
but we created it specifically to be able to upgrade applications with legacy
security protocols - like SSH, OpenVPN, and Postgres - to take
advantage of the features of modern TLS, such as ALPN and SNI
(which makes them routable through almost every type of firewall).

See https://telebit.cloud/sclient for more info.

# Package Basics

In the simplest case you set the connection info:

	tun := &sclient.Tunnel{
		RemoteAddress: "example.com",
		RemotePort:    443,
		LocalAddress:  "localhost",
		LocalPort:     3000,
	}
	ctx := context.Background()

	listener, err := tun.Listen()
	if err != nil {
		return err
	}
	defer listener.Close()

	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go func() { _ = tun.Serve(ctx, conn) }()
	}

Probe dials the remote once and hangs up. Listen binds the local address. Serve
relays one accepted connection; canceling ctx ends the session in flight. The
accept loop, the reporting, and the exit codes belong to the caller. Stdio is
one dial with nothing to bind, so it needs no probe: `StdioConn("-")` is stdin
and stdout as a `net.Conn`.

# SSH mode

Set `SSHPort` and the session changes shape: the name is dialled on the SSH port
and the TLS port at the same time, the ALPN check and the RFC 4253 version string
decide which of them is the SSH server for that name, and the local side is relayed
onto the winner.

	err := tun.ServeSSH(ctx, conn, os.Stderr, true, true)

`progress` says whether the session may name the port that won; `verbose` says
whether it may name every candidate and why it lost. Both are the caller's
decision. `ErrNoServer` marks a failed probe: the error names the remote and
indents every candidate that lost, so the caller prints it with its own name in
front. When the local side is stdio - ssh's `ProxyCommand` - the error also ends
with ssh's own closing line and the ports tried.

# Deprecated

`DialAndListen` is the v1.5.1 lifecycle in one call, progress lines on stderr.
`Silent` quiets those lines; it says nothing about what a caller prints.

# Try the CLI

If you'd like to better understand what sclient does, you can try it out with `go run`:

	go get github.com/therootcompany/sclient/cmd/sclient
	go run github.com/therootcompany/sclient/cmd/sclient example.com:443 localhost:3000
	curl http://localhost:3000 -H "Host: example.com"

Pre-built versions for various platforms are also available at
https://telebit.cloud/sclient
*/
package sclient
