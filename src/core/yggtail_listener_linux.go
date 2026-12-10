package core

import "syscall"

// Linux accept(2) reports pending errors on the new connection through the
// listening socket. The listener itself is still usable.
func pendingNetworkError(err syscall.Errno) bool {
	switch err {
	case syscall.ENETDOWN, syscall.EPROTO, syscall.ENOPROTOOPT, syscall.EHOSTDOWN,
		syscall.ENONET, syscall.EHOSTUNREACH, syscall.EOPNOTSUPP, syscall.ENETUNREACH:
		return true
	default:
		return false
	}
}
