package procutil

import "io"

// noopCloser is the cross-platform fallback returned by SuperviseTree
// when there is nothing to supervise (non-Windows builds, or a cmd that
// never started). Its Close is always safe to call.
type noopCloser struct{}

func (noopCloser) Close() error { return nil }

// Ensure the fallback satisfies io.Closer at compile time.
var _ io.Closer = noopCloser{}
