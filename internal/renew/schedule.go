// Package renew decides when certificates are renewed and keeps them renewed.
package renew

import (
	"math/rand/v2"
	"time"
)

// Retry delays after a failed renewal.
const (
	MinBackoff = 30 * time.Second
	MaxBackoff = 10 * time.Minute
)

// NextRenewal returns how long to wait before renewing a certificate that is
// valid from notBefore to notAfter. It uses the same timing as
// "step ca renew --daemon": renew when about a third of the lifetime is left,
// minus a random jitter of up to a twentieth of the lifetime, so that many
// certificates issued at the same time are not all renewed at the same moment.
func NextRenewal(notBefore, notAfter, now time.Time) time.Duration {
	return nextRenewal(notBefore, notAfter, now, rand.Int64N)
}

func nextRenewal(notBefore, notAfter, now time.Time, randN func(int64) int64) time.Duration {
	period := notAfter.Sub(notBefore)
	jitter := period / 20

	d := notAfter.Sub(now) - period/3
	switch {
	case d <= 0:
		return 0
	case jitter <= 0:
		return d
	case d < jitter:
		return time.Duration(randN(int64(d)))
	default:
		return d - time.Duration(randN(int64(jitter)))
	}
}

// Backoff returns how long to wait before retry number attempt (1 for the
// first retry). The delay starts at MinBackoff and doubles up to MaxBackoff.
func Backoff(attempt int) time.Duration {
	d := MinBackoff
	for i := 1; i < attempt && d < MaxBackoff; i++ {
		d *= 2
	}
	return min(d, MaxBackoff)
}
