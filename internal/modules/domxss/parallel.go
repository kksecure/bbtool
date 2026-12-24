package domxss

import (
	"sync"
	"sync/atomic"

	"github.com/go-rod/rod"
)

// TabOpener opens one extra tab in the SAME browser session as the page
// under test (same cookie store, so the same logged-in session, plus the
// same dialog auto-dismiss/stealth setup), returning ok=false when no tab
// can be opened right now. Never blocks: a tab that isn't available is
// simply not used, so the worst case is the original one-tab speed.
type TabOpener func() (tab *rod.Page, release func(), ok bool)

// maxHelperTabs is how many extra tabs one test may use on top of the
// page itself (4 navigations in flight at most). Kept small on purpose:
// each tab is a full page render, and the target sees at most 4
// concurrent page loads from one scan -- still well below what a single
// real user's browser makes loading one page with its assets.
const maxHelperTabs = 3

// runAttempts runs attempt(tab, i) for every i in [0, n) and returns the
// finding of the LOWEST index that produced one -- exactly the finding
// the original one-tab loop (try 0, 1, 2, ... and stop at the first hit)
// would have returned. Only the wall-clock changes: attempts are spread
// across page plus up to maxHelperTabs extra tabs from open, each tab
// used by exactly one goroutine. Every attempt below the winning index
// is always run (nothing the serial loop would have tried is skipped);
// attempts above an already-found hit are skipped, as the serial loop
// would have skipped them too.
//
// With open == nil (or no tab available) it is literally the serial
// loop on page.
func runAttempts(page *rod.Page, open TabOpener, n int, attempt func(tab *rod.Page, i int) *Finding) *Finding {
	if n <= 0 {
		return nil
	}
	tabs := []*rod.Page{page}
	if open != nil {
		for len(tabs)-1 < maxHelperTabs && len(tabs) < n {
			t, release, ok := open()
			if !ok {
				break
			}
			defer release()
			tabs = append(tabs, t)
		}
	}
	if len(tabs) == 1 {
		for i := 0; i < n; i++ {
			if f := attempt(page, i); f != nil {
				return f
			}
		}
		return nil
	}

	results := make([]*Finding, n)
	var best atomic.Int64
	best.Store(int64(n))
	var next atomic.Int64
	var wg sync.WaitGroup
	for _, tab := range tabs {
		wg.Add(1)
		go func(tab *rod.Page) {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= n {
					return
				}
				if int64(i) > best.Load() {
					continue // a lower index already hit; the serial loop would never reach this one
				}
				f := attempt(tab, i)
				if f == nil {
					continue
				}
				results[i] = f
				for {
					cur := best.Load()
					if int64(i) >= cur || best.CompareAndSwap(cur, int64(i)) {
						break
					}
				}
			}
		}(tab)
	}
	wg.Wait()
	if b := best.Load(); b < int64(n) {
		return results[b]
	}
	return nil
}

func firstOpener(open []TabOpener) TabOpener {
	if len(open) > 0 {
		return open[0]
	}
	return nil
}
