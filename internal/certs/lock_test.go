package certs

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
)

func TestLocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l Locks
		ctx := context.Background()

		unlockA, err := l.Lock(ctx, "a.example.internal")
		if err != nil {
			t.Fatal(err)
		}

		// Another name is not blocked.
		unlockB, err := l.Lock(ctx, "b.example.internal")
		if err != nil {
			t.Fatal(err)
		}
		unlockB()

		// The same name waits until it is unlocked.
		got := make(chan struct{})
		go func() {
			unlock, err := l.Lock(ctx, "a.example.internal")
			if err != nil {
				t.Error(err)
				return
			}
			close(got)
			unlock()
		}()
		synctest.Wait()
		select {
		case <-got:
			t.Fatal("second Lock did not wait")
		default:
		}

		unlockA()
		synctest.Wait()
		select {
		case <-got:
		default:
			t.Fatal("second Lock did not get the lock after unlock")
		}
	})
}

func TestLocksCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var l Locks
		unlock, err := l.Lock(context.Background(), "a.example.internal")
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error)
		go func() {
			_, err := l.Lock(ctx, "a.example.internal")
			done <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want context.Canceled", err)
		}
	})
}
