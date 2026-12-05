package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

func passphraseFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimSuffix(data, []byte("\n"))
	data = bytes.TrimSuffix(data, []byte("\r"))
	if len(data) == 0 {
		return nil, errors.New("empty passphrase file")
	}
	return data, nil
}

// promptPassphrase reads a passphrase from /dev/tty with echo off, so stdin
// can carry the invite file.
func promptPassphrase(label string) (pass []byte, err error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("cannot open terminal to read passphrase: use --passphrase-file")
	}
	defer tty.Close()
	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(signals)
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
		return nil, err
	}
	defer func() {
		restore := unix.IoctlSetTermios(fd, unix.TCSETS, old)
		if err == nil {
			err = restore
		}
		_, _ = fmt.Fprintln(tty)
	}()
	if _, err := fmt.Fprint(tty, label); err != nil {
		return nil, err
	}
	type readResult struct {
		data []byte
		err  error
	}
	read := make(chan readResult, 1)
	go func() { s, err := bufio.NewReader(tty).ReadBytes('\n'); read <- readResult{s, err} }()
	select {
	case <-signals:
		return nil, errors.New("passphrase entry interrupted")
	case result := <-read:
		if result.err != nil && result.err != io.EOF {
			return nil, result.err
		}
		pass = bytes.TrimSuffix(result.data, []byte("\n"))
		if len(pass) == 0 {
			return nil, errors.New("empty invite passphrase")
		}
		return pass, nil
	}
}
