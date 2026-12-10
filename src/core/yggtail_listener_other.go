//go:build !linux

package core

import "syscall"

func pendingNetworkError(syscall.Errno) bool { return false }
