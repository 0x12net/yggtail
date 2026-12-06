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

// passphraseFile reads a passphrase file; like a key file, one readable by
// others only produces a warning (section 13 item 3).
func (c cli) passphraseFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&^0600 != 0 {
		fmt.Fprintf(c.stderr, "Warning: passphrase file %s has permissions wider than 0600\n", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return nil, err
	}
	if len(data) > 4096 {
		return nil, errors.New("passphrase file longer than 4 KiB")
	}
	data = bytes.TrimSuffix(data, []byte("\n"))
	data = bytes.TrimSuffix(data, []byte("\r"))
	if len(data) == 0 {
		return nil, errors.New("empty passphrase file")
	}
	return data, nil
}

// promptSignals end a passphrase prompt with echo restored; SIGTSTP is among
// them, since a prompt stopped by Ctrl-Z would leave the shell without echo.
// SIGTTIN and SIGTTOU are not caught: a background job that catches them
// retries its terminal call forever instead of stopping. A background prompt
// fails before touching the terminal instead (foreground).
var promptSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP}

// foreground fails unless the process group owns the terminal.
func foreground(tty *os.File) error {
	pgrp, err := unix.IoctlGetInt(int(tty.Fd()), unix.TIOCGPGRP)
	if err != nil || pgrp != unix.Getpgrp() {
		return errors.New("the passphrase prompt needs the foreground terminal: run in the foreground or use --passphrase-file")
	}
	return nil
}

// promptPassphrase reads a passphrase from /dev/tty with echo off, so stdin
// can carry the invite file.
func promptPassphrase(label string) (pass []byte, err error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("cannot open terminal to read passphrase: use --passphrase-file")
	}
	defer tty.Close()
	if err := foreground(tty); err != nil {
		return nil, err
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, promptSignals...)
	defer signal.Stop(signals)
	return readQuiet(tty, label, signals)
}

// readQuiet reads one line from tty with echo off until a signal arrives.
func readQuiet(tty *os.File, label string, signals <-chan os.Signal) (pass []byte, err error) {
	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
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
