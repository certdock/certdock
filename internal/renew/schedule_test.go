package renew

import (
	"testing"
	"time"
)

func TestNextRenewal(t *testing.T) {
	start := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)

	// Fake random sources that return the smallest and largest allowed value.
	lowest := func(n int64) int64 { return 0 }
	highest := func(n int64) int64 { return n - 1 }

	tests := []struct {
		name      string
		lifetime  time.Duration
		elapsed   time.Duration
		randN     func(int64) int64
		want      time.Duration
		wantBound time.Duration // 0 means randN must not be called
	}{
		{
			name:      "24h certificate just issued, no jitter",
			lifetime:  24 * time.Hour,
			randN:     lowest,
			want:      16 * time.Hour,
			wantBound: 72 * time.Minute,
		},
		{
			name:      "24h certificate just issued, full jitter",
			lifetime:  24 * time.Hour,
			randN:     highest,
			want:      16*time.Hour - 72*time.Minute + 1,
			wantBound: 72 * time.Minute,
		},
		{
			name:      "10m certificate just issued",
			lifetime:  10 * time.Minute,
			randN:     lowest,
			want:      10*time.Minute - 10*time.Minute/3,
			wantBound: 30 * time.Second,
		},
		{
			name:      "less than the jitter left before the renewal point",
			lifetime:  24 * time.Hour,
			elapsed:   15*time.Hour + 30*time.Minute,
			randN:     highest,
			want:      30*time.Minute - 1,
			wantBound: 30 * time.Minute,
		},
		{
			name:     "renewal point reached",
			lifetime: 24 * time.Hour,
			elapsed:  16 * time.Hour,
			want:     0,
		},
		{
			name:     "past the renewal point",
			lifetime: 24 * time.Hour,
			elapsed:  20 * time.Hour,
			want:     0,
		},
		{
			name:     "expired",
			lifetime: 24 * time.Hour,
			elapsed:  48 * time.Hour,
			want:     0,
		},
		{
			name:     "lifetime too short for jitter",
			lifetime: 10,
			elapsed:  0,
			want:     10 - 10/3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotBound time.Duration
			randN := func(n int64) int64 {
				gotBound = time.Duration(n)
				if tt.randN == nil {
					t.Fatalf("random source called with %v, want no call", time.Duration(n))
				}
				return tt.randN(n)
			}

			got := nextRenewal(start, start.Add(tt.lifetime), start.Add(tt.elapsed), randN)
			if got != tt.want {
				t.Errorf("nextRenewal = %v, want %v", got, tt.want)
			}
			if gotBound != tt.wantBound {
				t.Errorf("random bound = %v, want %v", gotBound, tt.wantBound)
			}
		})
	}
}

func TestNextRenewalRange(t *testing.T) {
	start := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	end := start.Add(24 * time.Hour)
	lo, hi := 16*time.Hour-72*time.Minute, 16*time.Hour

	for range 1000 {
		got := NextRenewal(start, end, start)
		if got <= lo || got > hi {
			t.Fatalf("NextRenewal = %v, want in (%v, %v]", got, lo, hi)
		}
	}
}

func TestBackoff(t *testing.T) {
	tests := []struct {
		attempt int
		want    time.Duration
	}{
		{0, 30 * time.Second},
		{1, 30 * time.Second},
		{2, time.Minute},
		{3, 2 * time.Minute},
		{4, 4 * time.Minute},
		{5, 8 * time.Minute},
		{6, 10 * time.Minute},
		{7, 10 * time.Minute},
		{1000, 10 * time.Minute},
	}
	for _, tt := range tests {
		if got := Backoff(tt.attempt); got != tt.want {
			t.Errorf("Backoff(%d) = %v, want %v", tt.attempt, got, tt.want)
		}
	}
}
