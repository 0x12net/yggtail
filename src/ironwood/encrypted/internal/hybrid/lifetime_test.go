package hybrid

import (
	"testing"
	"time"
)

func TestLifetimeOneWayTraffic(t *testing.T) {
	now := time.Now()
	sender, receiver := NewLifetime(now), NewLifetime(now)
	for i := 0; i < 120; i++ {
		at := now.Add(time.Duration(i) * time.Second)
		s := sender.Tick(at, false, false, true)
		if s.StartSetup || s.Keepalive || !sender.CanSend() {
			t.Fatalf("unexpected sender action at %d: %+v", i, s)
		}
		sender.Sent(at, true)
		r := receiver.Tick(at, false, false, false)
		if r.StartSetup || !receiver.CanSend() {
			t.Fatalf("unexpected receiver action at %d: %+v", i, r)
		}
		if r.Keepalive {
			receiver.Sent(at, false)
			sender.Received(at, false)
		}
		receiver.Received(at, true)
	}
}

func TestLifetimeRestartSilence(t *testing.T) {
	now := time.Now()
	l := NewLifetime(now)
	for i := 0; i < 15; i++ {
		at := now.Add(time.Duration(i) * time.Second)
		if a := l.Tick(at, false, false, true); a.StartSetup {
			t.Fatal("premature setup")
		}
		l.Sent(at, true)
	}
	at := now.Add(15 * time.Second)
	if a := l.Tick(at, true, false, true); !a.StartSetup || !a.DisableSend || a.StartRekey {
		t.Fatalf("silence must supersede rekey: %+v", a)
	}
	l.Received(at, true)
	if l.CanSend() || !l.CanReceive() {
		t.Fatal("late packet reactivated sending")
	}
	if a := l.Tick(at.Add(time.Second), false, false, true); !a.StartSetup || a.Keepalive {
		t.Fatalf("writes must continue setup demand: %+v", a)
	}
}

func TestLifetimeAsymmetricIdle(t *testing.T) {
	now := time.Now()
	sender, receiver := NewLifetime(now), NewLifetime(now.Add(time.Second))
	sender.Sent(now, true)
	receiver.Received(now.Add(time.Second), true)
	at := now.Add(11 * time.Second)
	if a := receiver.Tick(at, false, false, false); !a.Keepalive {
		t.Fatal("missing keepalive")
	}
	receiver.Sent(at, false)
	sender.Received(at, false)
	if a := sender.Tick(now.Add(179*time.Second), false, false, false); a.DisableSend {
		t.Fatal("premature idle expiry")
	}
	if a := sender.Tick(now.Add(180*time.Second), false, false, false); !a.DisableSend || a.StartSetup || a.StartRekey {
		t.Fatalf("idle send deadline: %+v", a)
	}
	if a := receiver.Tick(now.Add(181*time.Second), false, false, false); !a.DisableSend {
		t.Fatal("receiver idle send deadline")
	}
	sender.Received(now.Add(189*time.Second), true)
	if a := sender.Tick(now.Add(200*time.Second), true, false, false); a.StartRekey || a.Keepalive || a.EraseReceive {
		t.Fatalf("receive-only late packet: %+v", a)
	}
	if a := sender.Tick(now.Add(210*time.Second), false, false, false); !a.EraseReceive || sender.CanReceive() {
		t.Fatal("late data extended expiry")
	}
	if !receiver.CanReceive() {
		t.Fatal("receiver erased before its own deadline")
	}
	if a := receiver.Tick(now.Add(211*time.Second), false, false, true); !a.EraseReceive || !a.StartSetup {
		t.Fatalf("expiry and new demand: %+v", a)
	}
}

func TestLifetimePeriodicGossip(t *testing.T) {
	now := time.Now()
	l := NewLifetime(now)
	for i := 0; i < 9; i++ {
		at := now.Add(time.Duration(70*i) * time.Second)
		if a := l.Tick(at, false, false, true); a.StartSetup || a.DisableSend {
			t.Fatalf("gossip cycle %d: %+v", i, a)
		}
		l.Sent(at, true)
		l.Received(at.Add(time.Second), true)
		l.Sent(at.Add(2*time.Second), true)
		l.Received(at.Add(3*time.Second), false)
	}
}

func TestLifetimeRekeyLimits(t *testing.T) {
	now := time.Now()
	l := NewLifetime(now)
	l.Received(now.Add(590*time.Second), true)
	at := now.Add(rekeyAge)
	if a := l.Tick(at, false, false, false); !a.StartRekey {
		t.Fatal("soft age")
	}
	l.RekeyFailed(at)
	if a := l.Tick(at.Add(time.Millisecond), true, false, true); a.StartRekey {
		t.Fatal("no retry pause")
	}
	if a := l.Tick(at.Add(time.Second), true, false, true); !a.StartRekey {
		t.Fatal("missing retry")
	}
	if !l.InstallRekey(at.Add(time.Second)) {
		t.Fatal("active rekey rejected")
	}
	if !l.lastActivity.Equal(now.Add(590 * time.Second)) {
		t.Fatal("rekey refreshed activity")
	}
	l.Received(at.Add(710*time.Second), true)
	hardAt := at.Add(time.Second + hardAge)
	if a := l.Tick(hardAt, false, false, true); !a.DisableSend || !a.StartSetup || a.StartRekey {
		t.Fatalf("hard age: %+v", a)
	}
	for _, demand := range []bool{false, true} {
		x := NewLifetime(now)
		if a := x.Tick(now, true, true, demand); !a.DisableSend || a.StartSetup != demand || a.StartRekey {
			t.Fatalf("hard counters: %+v", a)
		}
		if a := x.Tick(now, false, false, true); !a.StartSetup {
			t.Fatal("hard limit must disable send until fresh setup")
		}
	}
}
