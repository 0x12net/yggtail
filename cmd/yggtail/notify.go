package main

import (
	"net"
	"os"
)

// serviceNotifier speaks the sd_notify protocol of a systemd Type=notify
// service: one datagram per state change to the socket in NOTIFY_SOCKET. It
// is written here, a few lines, instead of adding a dependency (section 15 item 139).
type serviceNotifier struct{ addr *net.UnixAddr }

// takeNotifier reads NOTIFY_SOCKET and removes it from the environment, so
// nft and resolvectl started by the daemon never speak for the service.
// Without the variable (OpenRC, BusyBox, a shell) the notifier does nothing.
func takeNotifier() serviceNotifier {
	path := os.Getenv("NOTIFY_SOCKET")
	_ = os.Unsetenv("NOTIFY_SOCKET")
	if path == "" || (path[0] != '/' && path[0] != '@') {
		return serviceNotifier{}
	}
	if path[0] == '@' {
		// An abstract socket: the name starts with a NUL byte.
		path = "\x00" + path[1:]
	}
	return serviceNotifier{&net.UnixAddr{Name: path, Net: "unixgram"}}
}

// notify sends state, for example "READY=1"; a failure is returned for the
// log and never stops the daemon.
func (s serviceNotifier) notify(state string) error {
	if s.addr == nil {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, s.addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	return err
}
