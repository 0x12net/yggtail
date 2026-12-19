package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServiceNotifier(t *testing.T) {
	for name, path := range map[string]string{
		"path":     filepath.Join(t.TempDir(), "notify"),
		"abstract": "@yggtail-test-notify-" + filepath.Base(t.TempDir()),
	} {
		t.Run(name, func(t *testing.T) {
			listen := path
			if path[0] == '@' {
				listen = "\x00" + path[1:]
			}
			l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: listen, Net: "unixgram"})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			t.Setenv("NOTIFY_SOCKET", path)
			n := takeNotifier()
			if _, set := os.LookupEnv("NOTIFY_SOCKET"); set {
				t.Fatal("NOTIFY_SOCKET stays in the environment of child processes")
			}
			for _, state := range []string{"READY=1", "STOPPING=1"} {
				if err := n.notify(state); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 64)
				_ = l.SetReadDeadline(time.Now().Add(5 * time.Second))
				count, err := l.Read(buf)
				if err != nil || string(buf[:count]) != state {
					t.Fatalf("got %q, %v; want %q", buf[:count], err, state)
				}
			}
		})
	}
}

func TestServiceNotifierWithoutSocket(t *testing.T) {
	for _, value := range []string{"", "relative/path"} {
		t.Setenv("NOTIFY_SOCKET", value)
		if err := takeNotifier().notify("READY=1"); err != nil {
			t.Fatal(err)
		}
	}
}
