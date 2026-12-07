package certify

import (
	"errors"
	"fmt"
	"time"

	"github.com/ipfs/go-cid"

	"github.com/shruggr/skein/gohost/host"
	"github.com/shruggr/skein/gohost/pool"
)

// pageSize: issues read per `events` call.
const pageSize = 128

// follower: one instance's queue of issues (the pattern of skein-messagebox's live followers). Its
// marker is read and written by its own loop only.
type follower struct {
	handle string
	marker any  // the place of the last issue done ({s, i, thread}); nil: from the first
	read   bool // the marker was read from `latest onboard/certified` (the first drain)

	running, again bool          // under Service.mu
	retry          time.Duration // the next back-off; 0: none pending
	timer          *time.Timer   // a pending back-off's
	gone           bool          // the instance is gone (404): never woken again
}

// Notices: the service's part of the host's one notice sink (host.Config.Notices). A wake-up only:
// an `emit` of onboard/issue wakes that instance's follower (made on the first), as does the host's
// start of an instance holding the onboard app (host.NoticeStarted: an issue left from before is
// certified); a `failed` notice wakes the follower of that handle, if any (the kernel may have dropped
// emits of saves that did commit). Never blocks, never calls the pool.
func (s *Service) Notices(handle string, ns []pool.Notice) {
	issue, failed := false, false
	for _, n := range ns {
		switch n.Op {
		case host.NoticeStarted:
			issue = issue || s.holdsApp(handle)
		case "failed":
			failed = true
		case "emit":
			if e, err := pool.DecodeEmit(n.V); err == nil && e.Address == IssueFact {
				issue = true
			}
		}
	}
	if !issue && !failed {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.h == nil || s.closed {
		return
	}
	if issue {
		s.wakeLocked(s.followerLocked(handle))
		return
	}
	if f := s.followers[handle]; f != nil {
		s.wakeLocked(f)
	}
}

// holdsApp: whether the host runs handle with the onboard app (host.Host.Instances; not the pool).
func (s *Service) holdsApp(handle string) bool {
	s.mu.Lock()
	h := s.h
	s.mu.Unlock()
	if h == nil {
		return false
	}
	for _, in := range h.Instances() {
		if in.Handle == handle {
			for _, a := range in.Apps {
				if a == App {
					return true
				}
			}
		}
	}
	return false
}

// followerLocked: the follower of handle, made if none. Under s.mu.
func (s *Service) followerLocked(handle string) *follower {
	f := s.followers[handle]
	if f == nil {
		f = &follower{handle: handle}
		s.followers[handle] = f
	}
	return f
}

// wakeLocked: run f's loop, or have it run once more. Under s.mu.
func (s *Service) wakeLocked(f *follower) {
	if s.closed || f.gone {
		return
	}
	if f.running {
		f.again = true
		return
	}
	f.running = true
	s.wg.Add(1)
	go s.loop(f)
}

func (s *Service) loop(f *follower) {
	defer s.wg.Done()
	for {
		out, err := s.drain(f)
		if err != nil && s.ctx.Err() == nil {
			s.log.Warn("certify: an instance's issues not read", "handle", f.handle, "error", err)
			out = transient
		}
		s.mu.Lock()
		switch out {
		case gone:
			f.gone = true
			delete(s.followers, f.handle)
		case transient:
			s.backoffLocked(f)
		default:
			f.retry = 0
		}
		if f.again && !s.closed && !f.gone {
			f.again = false
			s.mu.Unlock()
			continue
		}
		f.running = false
		s.mu.Unlock()
		return
	}
}

// backoffLocked: wake f again after its back-off (doubling, at most MaxRetry). Under s.mu.
func (s *Service) backoffLocked(f *follower) {
	if s.closed {
		return
	}
	if f.retry == 0 {
		f.retry = s.c.Retry
	} else if f.retry *= 2; f.retry > MaxRetry {
		f.retry = MaxRetry
	}
	if f.timer != nil {
		f.timer.Stop()
	}
	f.timer = time.AfterFunc(f.retry, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.wakeLocked(f)
	})
}

// outcome: how a drain ended.
type outcome int

const (
	caughtUp  outcome = iota // every issue after the marker done
	stopped                  // a refusal that is not transient: the marker stays; the next wake retries
	transient                // a failure that may pass: retried after the back-off
	gone                     // the instance is gone
)

// row: one `events` row.
type row struct {
	place  any
	id     cid.Cid
	record map[string]any
}

// page: one `events` read on a view of handle.
func (s *Service) page(handle string, q map[string]any) ([]row, error) {
	var rows []row
	err := s.h.Pool().View(s.ctx, handle, func(c *pool.Call) error {
		r, err := c.Op("events", q)
		if err != nil {
			return err
		}
		if r.Error != "" {
			return fmt.Errorf("events: %s", r.Error)
		}
		v, err := r.Value()
		if err != nil {
			return err
		}
		list, ok := v.([]any)
		if !ok {
			return fmt.Errorf("events: not a list: %T", v)
		}
		for _, x := range list {
			m, _ := x.(map[string]any)
			id, okc := m["cid"].(cid.Cid)
			rec, okr := m["record"].(map[string]any)
			if m["place"] == nil || !okc || !okr {
				return errors.New("events: a row that is not {name, place, cid, record}")
			}
			rows = append(rows, row{place: m["place"], id: id, record: rec})
		}
		return nil
	})
	return rows, err
}

// drain: the marker (first time: `latest onboard/certified`'s place), then every issue after it, page
// by page, each certified and handed in, in index order.
func (s *Service) drain(f *follower) (outcome, error) {
	if !f.read {
		rows, err := s.page(f.handle, map[string]any{"name": CertifiedFact, "latest": true})
		if err != nil {
			return transient, err
		}
		if len(rows) > 0 {
			p, ok := rows[len(rows)-1].record["place"].(map[string]any)
			if !ok {
				return stopped, fmt.Errorf("the latest %s names no place", CertifiedFact)
			}
			f.marker = p
		}
		f.read = true
	}
	for {
		if s.ctx.Err() != nil {
			return transient, nil
		}
		q := map[string]any{"name": IssueFact, "limit": pageSize}
		if f.marker != nil {
			q["after"] = f.marker
		}
		rows, err := s.page(f.handle, q)
		if err != nil {
			return transient, err
		}
		for _, r := range rows {
			switch out := s.issue(f.handle, r); out {
			case caughtUp: // this issue done
				f.marker = r.place
			default:
				return out, nil
			}
		}
		if len(rows) < pageSize {
			return caughtUp, nil
		}
	}
}
