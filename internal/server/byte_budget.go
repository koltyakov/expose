package server

import "github.com/koltyakov/expose/internal/bytebudget"

// byteBudget bounds retained response storage rather than payload length. Queue
// admission reserves buffer capacity with a minimum charge for tiny entries.
// A zero limit is unlimited for manually constructed sessions; production
// limits are set before publishing.
type byteBudget struct {
	limit int64
	used  bytebudget.Counter
}

func (b *byteBudget) acquire(n int64) bool {
	if b == nil {
		return true
	}
	return b.used.Reserve(n, b.limit)
}

func (b *byteBudget) release(n int64) {
	if b != nil {
		b.used.Add(-n)
	}
}
