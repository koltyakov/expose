// Package bytebudget accounts for storage retained by concurrent writers.
package bytebudget

import "sync/atomic"

type Counter struct{ atomic.Int64 }

// Reserve adds n bytes only if they fit. Zero limit means unlimited.
func (c *Counter) Reserve(n, limit int64) bool {
	for used := c.Load(); ; used = c.Load() {
		if limit > 0 && n > limit-used {
			return false
		}
		if c.CompareAndSwap(used, used+n) {
			return true
		}
	}
}
