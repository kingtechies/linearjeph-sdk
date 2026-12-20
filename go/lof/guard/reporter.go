package guard

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Event is one request as reported back for probe and scan detection (CONTRACT-v2 §O): {ip, path, status, ua, at}.
// Query strings are never reported, only the path.
type Event struct {
	IP     string
	Path   string
	Status int
	UA     string
	At     time.Time
}

func (e Event) json() map[string]any {
	return map[string]any{"ip": e.IP, "path": e.Path, "status": e.Status, "ua": e.UA, "at": e.At.UTC().Format(time.RFC3339)}
}

// reporter batches events and sends them from one goroutine through a bounded channel. Offering never blocks the
// request: when the channel is full the event is dropped and counted.
type reporter struct {
	ch       chan Event
	send     func(ctx context.Context, batch []map[string]any)
	size     int
	every    time.Duration
	timeout  time.Duration
	dropped  atomic.Int64
	sent     atomic.Int64
	done     chan struct{}
	closeMu  sync.RWMutex
	closed   bool
	flushReq chan chan struct{}
}

func newReporter(queue, size int, every, timeout time.Duration, send func(ctx context.Context, batch []map[string]any)) *reporter {
	r := &reporter{ch: make(chan Event, queue), send: send, size: size, every: every, timeout: timeout,
		done: make(chan struct{}), flushReq: make(chan chan struct{})}
	go r.run()
	return r
}

func (r *reporter) offer(e Event) {
	r.closeMu.RLock()
	defer r.closeMu.RUnlock()
	if r.closed {
		r.dropped.Add(1)
		return
	}
	select {
	case r.ch <- e:
	default:
		r.dropped.Add(1)
	}
}

func (r *reporter) run() {
	defer close(r.done)
	t := time.NewTicker(r.every)
	defer t.Stop()
	batch := make([]map[string]any, 0, r.size)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
		func() {
			defer func() { _ = recover() }() // a panicking sink must never kill reporting
			r.send(ctx, batch)
		}()
		cancel()
		r.sent.Add(int64(len(batch)))
		batch = make([]map[string]any, 0, r.size)
	}
	for {
		select {
		case e, ok := <-r.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, e.json())
			if len(batch) >= r.size {
				flush()
			}
		case <-t.C:
			flush()
		case ack := <-r.flushReq:
			for drained := false; !drained; {
				select {
				case e := <-r.ch:
					batch = append(batch, e.json())
					if len(batch) >= r.size {
						flush()
					}
				default:
					drained = true
				}
			}
			flush()
			close(ack)
		}
	}
}

// Flush sends everything queued so far and waits for it (or ctx).
func (r *reporter) Flush(ctx context.Context) error {
	ack := make(chan struct{})
	select {
	case r.flushReq <- ack:
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-ack:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close flushes the queue and stops the goroutine. It is safe to call more than once.
func (r *reporter) Close(ctx context.Context) error {
	r.closeMu.Lock()
	if r.closed {
		r.closeMu.Unlock()
		<-r.done
		return nil
	}
	r.closed = true
	close(r.ch)
	r.closeMu.Unlock()
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
