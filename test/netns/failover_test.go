//go:build linux && netns

package netns

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestFailoverSessions(t *testing.T) {
	target, work := os.Getenv("YGGTAIL_FLOW_TARGET"), os.Getenv("YGGTAIL_FLOW_WORK")
	switch os.Getenv("YGGTAIL_FLOW_ROLE") {
	case "server":
		if err := serveFlows(target, work); err != nil {
			t.Fatal(err)
		}
	case "client":
		if err := measureFlows(target, work); err != nil {
			t.Fatal(err)
		}
	default:
		dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
		testbin, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		t.Log(run(t, filepath.Join(dir, "failover.sh"), bin, t.TempDir(), "persistent", testbin))
	}
}

// A single accepted connection per listener makes reconnecting impossible.
func serveFlows(target, work string) error {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return err
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	sshListener, err := net.Listen("tcp6", net.JoinHostPort(target, "2222"))
	if err != nil {
		return err
	}
	defer sshListener.Close()
	bulkListener, err := net.Listen("tcp6", net.JoinHostPort(target, "4222"))
	if err != nil {
		return err
	}
	defer bulkListener.Close()
	if err := os.WriteFile(filepath.Join(work, "flow-host.pub"), ssh.MarshalAuthorizedKey(signer.PublicKey()), 0644); err != nil {
		return err
	}
	result := make(chan error, 2)
	go func() {
		c, err := sshListener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer c.Close()
		server, channels, requests, err := ssh.NewServerConn(c, config)
		if err != nil {
			result <- err
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(requests)
		req := <-channels
		if req == nil || req.ChannelType() != "session" {
			result <- fmt.Errorf("expected SSH session channel")
			return
		}
		stream, requests, err := req.Accept()
		if err != nil {
			result <- err
			return
		}
		defer stream.Close()
		command := <-requests
		if command == nil || command.Type != "exec" {
			result <- fmt.Errorf("expected SSH command")
			return
		}
		if err = command.Reply(true, nil); err != nil {
			result <- err
			return
		}
		_, err = io.Copy(stream, stream) // Echo interactive commands on the original SSH session.
		result <- err
	}()
	go func() {
		c, err := bulkListener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer c.Close()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		data := make([]byte, 64*1024+sha256.Size)
		payload := data[sha256.Size:]
		if _, err = rand.Read(payload); err != nil {
			result <- err
			return
		}
		for seq := uint64(0); ; seq++ {
			binary.BigEndian.PutUint64(payload, seq)
			sum := sha256.Sum256(payload)
			copy(data, sum[:])
			if _, err = c.Write(data); err != nil {
				result <- err
				return
			}
			<-ticker.C
		}
	}()
	return <-result
}

func measureFlows(target, work string) error {
	raw, err := os.ReadFile(filepath.Join(work, "flow-host.pub"))
	if err != nil {
		return err
	}
	host, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	if err != nil {
		return err
	}
	client, err := ssh.Dial("tcp6", net.JoinHostPort(target, "2222"), &ssh.ClientConfig{User: "bench", HostKeyCallback: ssh.FixedHostKey(host), Timeout: 10 * time.Second})
	if err != nil {
		return err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	in, err := session.StdinPipe()
	if err != nil {
		return err
	}
	out, err := session.StdoutPipe()
	if err != nil {
		return err
	}
	if err = session.Start("echo-lines"); err != nil {
		return err
	}
	c, err := net.DialTimeout("tcp6", net.JoinHostPort(target, "4222"), 10*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	sshLog, err := os.Create(filepath.Join(work, "ssh.tsv"))
	if err != nil {
		return err
	}
	defer sshLog.Close()
	bulkLog, err := os.Create(filepath.Join(work, "bulk.tsv"))
	if err != nil {
		return err
	}
	defer bulkLog.Close()
	result := make(chan error, 2)
	stop := func() bool { _, err := os.Stat(filepath.Join(work, "flow.stop")); return err == nil }
	go func() {
		reader := bufio.NewReader(out)
		for seq := 0; !stop(); seq++ {
			line := fmt.Sprintf("%d\n", seq)
			if _, err := io.WriteString(in, line); err != nil {
				result <- err
				return
			}
			got, err := reader.ReadString('\n')
			if err != nil {
				result <- err
				return
			}
			if got != line {
				result <- fmt.Errorf("SSH echo %q, want %q", got, line)
				return
			}
			if _, err = fmt.Fprintf(sshLog, "%d\t%d\n", time.Now().UnixMilli(), seq); err != nil {
				result <- err
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		result <- nil
	}()
	go func() {
		var wireHash [sha256.Size]byte
		payload := make([]byte, 64*1024)
		for seq := uint64(0); !stop(); seq++ {
			if _, err := io.ReadFull(c, wireHash[:]); err != nil {
				result <- err
				return
			}
			if _, err := io.ReadFull(c, payload); err != nil {
				result <- err
				return
			}
			if sha256.Sum256(payload) != wireHash || binary.BigEndian.Uint64(payload) != seq {
				result <- fmt.Errorf("bulk checksum or sequence mismatch at %d", seq)
				return
			}
			if _, err := fmt.Fprintf(bulkLog, "%d\t%d\n", time.Now().UnixMilli(), seq); err != nil {
				result <- err
				return
			}
		}
		result <- nil
	}()
	for range 2 {
		if err := <-result; err != nil {
			return err
		}
	}
	return nil
}
