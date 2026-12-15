package certs

import (
	"context"
	"sync"
)

// Locks makes sure that only one task at a time checks or replaces the
// files of a certificate name. Without it, two writers could leave the key
// of one certificate next to another certificate. The zero value is ready
// to use.
type Locks struct {
	mu    sync.Mutex
	names map[string]chan struct{}
}

// Lock waits until the files of name are free and returns the function
// that frees them. It returns an error if ctx is canceled while it waits.
func (l *Locks) Lock(ctx context.Context, name string) (unlock func(), err error) {
	l.mu.Lock()
	if l.names == nil {
		l.names = map[string]chan struct{}{}
	}
	ch, ok := l.names[name]
	if !ok {
		ch = make(chan struct{}, 1)
		l.names[name] = ch
	}
	l.mu.Unlock()

	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
