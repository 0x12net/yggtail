package hybrid

import "time"

const (
	replyTimeout       = 10 * time.Second
	silenceTimeout     = 15 * time.Second
	idleSendTimeout    = 180 * time.Second
	idleReceiveTimeout = 210 * time.Second
	rekeyAge           = 10 * time.Minute
	hardAge            = 12 * time.Minute
	rekeyRetryPause    = time.Second
)

// LifetimeAction describes effects the owning session actor must apply in
// order: disable or erase keys, schedule a replacement, then send keepalive.
type LifetimeAction struct {
	DisableSend  bool
	EraseReceive bool
	StartSetup   bool
	StartRekey   bool
	Keepalive    bool
}

// Lifetime tracks the deadlines of a confirmed epoch. Time arguments must use
// a monotonic clock. The owning actor serializes access and checks Tick before
// processing each event, including after a process suspension.
type Lifetime struct {
	installed     time.Time
	lastActivity  time.Time
	replyAt       time.Time
	silenceAt     time.Time
	rekeyAfter    time.Time
	sendDisabled  bool
	receiveErased bool
}

func NewLifetime(now time.Time) *Lifetime {
	return &Lifetime{installed: now, lastActivity: now}
}

func (l *Lifetime) CanSend() bool    { return !l.sendDisabled && !l.receiveErased }
func (l *Lifetime) CanReceive() bool { return !l.receiveErased }

// InstallRekey is allowed only while the old epoch is active. A confirmed
// rekey preserves the application activity clock, and proves peer liveness.
func (l *Lifetime) InstallRekey(now time.Time) bool {
	if !l.CanSend() || now.Sub(l.lastActivity) >= idleSendTimeout || now.Sub(l.installed) >= hardAge ||
		(!l.silenceAt.IsZero() && !now.Before(l.silenceAt)) {
		return false
	}
	l.installed = now
	l.rekeyAfter = time.Time{}
	l.silenceAt = time.Time{}
	return true
}

// Sent records the successful sealing of a packet on the current epoch.
// A sealed application packet counts even if writing it to the router fails.
func (l *Lifetime) Sent(now time.Time, nonempty bool) {
	if !l.CanSend() || !nonempty {
		return
	}
	l.lastActivity = now
	l.replyAt = time.Time{}
	if l.silenceAt.IsZero() {
		l.silenceAt = now.Add(silenceTimeout)
	}
}

// Received records a fresh, authenticated current-epoch packet. Pass false
// for keepalives and fresh authenticated rekey flights; neither extends the
// application idle deadline or schedules a keepalive. Old epoch data and
// duplicate or unauthenticated packets must never call this method.
func (l *Lifetime) Received(now time.Time, nonempty bool) {
	if !l.CanSend() {
		return
	}
	l.silenceAt = time.Time{}
	if !nonempty {
		return
	}
	l.lastActivity = now
	if l.replyAt.IsZero() {
		l.replyAt = now.Add(replyTimeout)
	}
}

// RekeyFailed establishes the minimum pause between fresh rekey attempts.
func (l *Lifetime) RekeyFailed(now time.Time) {
	l.rekeyAfter = now.Add(rekeyRetryPause)
}

// Tick applies time and counter limits before any further data processing.
// softLimit and hardLimit come from the current sending direction, including
// the prospective packet size when checking a write. outboundDemand denotes
// pending or recent application writes. StartSetup/StartRekey are requests;
// the owner coalesces them with any candidate already in progress and handles
// setup retry, admission and resource reservations.
func (l *Lifetime) Tick(now time.Time, softLimit, hardLimit, outboundDemand bool) LifetimeAction {
	var action LifetimeAction
	idle := now.Sub(l.lastActivity)
	silent := !l.silenceAt.IsZero() && !now.Before(l.silenceAt)
	hard := hardLimit || now.Sub(l.installed) >= hardAge
	if l.CanSend() && (idle >= idleSendTimeout || silent || hard) {
		l.sendDisabled = true
		l.replyAt = time.Time{}
		l.silenceAt = time.Time{}
		l.rekeyAfter = time.Time{}
		action.DisableSend = true
		action.StartSetup = silent || outboundDemand
	}
	if !l.receiveErased && idle >= idleReceiveTimeout {
		l.receiveErased = true
		action.EraseReceive = true
	}
	if !l.CanSend() {
		action.StartSetup = action.StartSetup || outboundDemand
		return action
	}
	if !l.replyAt.IsZero() && !now.Before(l.replyAt) {
		action.Keepalive = true
		l.replyAt = time.Time{}
	}
	action.StartRekey = (softLimit || now.Sub(l.installed) >= rekeyAge) && !now.Before(l.rekeyAfter)
	return action
}
