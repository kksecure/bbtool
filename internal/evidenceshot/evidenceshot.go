// Package evidenceshot produces a report-ready evidence image for any
// finding by running it through a real headless browser: the affected
// page (when the finding has an http(s) URL) is loaded and captured, and
// that capture is composed -- again in the browser -- into an evidence
// card carrying the finding's title, severity, affected URL/port and its
// recorded evidence (request/response, tool output). Every finding in a
// report therefore gets a real image instead of an empty "paste
// screenshot here" box.
//
// It never replaces an existing screenshot: proof-of-execution captures
// (xssverify's real alert()/execution screenshots) always win -- see
// store.InsertFindingScreenshotIfAbsent.
package evidenceshot

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"

	"bbtool/internal/browserlaunch"
	"bbtool/internal/store"
)

const (
	idleClose     = 3 * time.Minute  // close the browser after this long unused
	pageBudget    = 35 * time.Second // whole live-page capture, navigation included
	cardBudget    = 20 * time.Second // rendering the evidence card
	pageCacheTTL  = 15 * time.Minute // many findings share one URL (header checks)
	maxConcurrent = 2
	maxEvidence   = 70 // evidence lines shown on the card
	viewportW     = 1366
	viewportH     = 800
)

const userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

type cached struct {
	png  []byte
	err  error
	when time.Time
}

// Shooter owns one lazily launched headless browser shared by every
// capture, closed again after idleClose of no use.
type Shooter struct {
	mu       sync.Mutex
	b        *rod.Browser
	l        *launcher.Launcher
	lastUsed time.Time
	active   int
	timer    *time.Timer

	sem chan struct{}

	cacheMu sync.Mutex
	cache   map[string]cached
}

var (
	defaultOnce sync.Once
	defaultS    *Shooter
)

// Default is the process-wide shooter (scan orchestrator and report
// endpoint share it, so there is only ever one evidence browser).
func Default() *Shooter {
	defaultOnce.Do(func() {
		defaultS = &Shooter{sem: make(chan struct{}, maxConcurrent), cache: map[string]cached{}}
	})
	return defaultS
}

func (s *Shooter) browser() (*rod.Browser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active++
	if s.b != nil {
		return s.b, nil
	}
	l := browserlaunch.New().Headless(true).Leakless(false).
		Set("ignore-certificate-errors").
		Set("user-agent", userAgent).
		Set("disable-gpu").
		Set("disable-extensions").
		Set("disable-background-networking").
		Set("disable-default-apps").
		Set("disable-sync").
		Set("mute-audio").
		Set("hide-scrollbars")
	u, err := browserlaunch.Launch(l)
	if err != nil {
		s.active--
		browserlaunch.Release(l)
		return nil, fmt.Errorf("evidenceshot: launching browser: %w", err)
	}
	b := rod.New().ControlURL(u)
	if err := b.Connect(); err != nil {
		s.active--
		l.Kill()
		browserlaunch.Release(l)
		return nil, fmt.Errorf("evidenceshot: connecting to browser: %w", err)
	}
	s.b, s.l = b, l
	return b, nil
}

// done marks one capture finished and arms the idle close.
func (s *Shooter) done() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	s.lastUsed = time.Now()
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(idleClose, s.closeIfIdle)
}

func (s *Shooter) closeIfIdle() {
	s.mu.Lock()
	if s.b == nil || s.active > 0 || time.Since(s.lastUsed) < idleClose {
		s.mu.Unlock()
		return
	}
	b, l := s.b, s.l
	s.b, s.l = nil, nil
	s.mu.Unlock()
	_ = b.Close()
	browserlaunch.Release(l)
}

// newPage opens a tab under both this shooter's and the process-wide tab
// gate. The returned release closes the tab.
func (s *Shooter) newPage(ctx context.Context) (*rod.Page, func(), error) {
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, func() {}, ctx.Err()
	}
	releaseGlobal, err := browserlaunch.AcquireTab(ctx)
	if err != nil {
		<-s.sem
		return nil, func() {}, err
	}
	b, err := s.browser()
	if err != nil {
		releaseGlobal()
		<-s.sem
		return nil, func() {}, err
	}
	page, err := b.Context(ctx).Page(proto.TargetCreateTarget{})
	if err != nil {
		s.done()
		releaseGlobal()
		<-s.sem
		return nil, func() {}, err
	}
	release := func() {
		_ = page.Context(context.Background()).Timeout(5 * time.Second).Close()
		s.done()
		releaseGlobal()
		<-s.sem
	}
	return page, release, nil
}

// Capture renders the evidence image (PNG) for f.
func (s *Shooter) Capture(ctx context.Context, f store.Finding) ([]byte, error) {
	var live []byte
	var liveErr error
	target := pageURL(f)
	if target != "" {
		live, liveErr = s.livePage(ctx, target)
	}
	card := renderCard(f, target, live, liveErr)
	return s.renderHTML(ctx, card)
}

func pageURL(f store.Finding) string {
	u, err := url.Parse(strings.TrimSpace(f.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	u.Fragment = ""
	return u.String()
}

// livePage loads target in a real tab and captures the viewport. Results
// (including failures) are cached per URL for pageCacheTTL.
func (s *Shooter) livePage(ctx context.Context, target string) ([]byte, error) {
	s.cacheMu.Lock()
	if c, ok := s.cache[target]; ok && time.Since(c.when) < pageCacheTTL {
		s.cacheMu.Unlock()
		return c.png, c.err
	}
	s.cacheMu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, pageBudget)
	defer cancel()
	png, err := s.capturePage(ctx, target)
	if ctx.Err() != nil && err == nil {
		err = ctx.Err()
	}
	s.cacheMu.Lock()
	for k, c := range s.cache {
		if time.Since(c.when) >= pageCacheTTL {
			delete(s.cache, k)
		}
	}
	s.cache[target] = cached{png: png, err: err, when: time.Now()}
	s.cacheMu.Unlock()
	return png, err
}

func (s *Shooter) capturePage(ctx context.Context, target string) ([]byte, error) {
	page, release, err := s.newPage(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	// A JavaScript dialog on load would block every later CDP call on
	// this page: accept any that appear.
	go page.EachEvent(func(e *proto.PageJavascriptDialogOpening) {
		_ = proto.PageHandleJavaScriptDialog{Accept: true}.Call(page)
	})()
	if err := (proto.EmulationSetDeviceMetricsOverride{Width: viewportW, Height: viewportH, DeviceScaleFactor: 1}).Call(page); err != nil {
		return nil, err
	}
	if err := page.Timeout(25 * time.Second).Navigate(target); err != nil {
		return nil, fmt.Errorf("navigation failed: %w", err)
	}
	_ = page.Timeout(10 * time.Second).WaitLoad()
	_ = page.Timeout(4 * time.Second).WaitStable(400 * time.Millisecond)
	return page.Timeout(10*time.Second).Screenshot(false, &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatPng})
}

func (s *Shooter) renderHTML(ctx context.Context, doc string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, cardBudget)
	defer cancel()
	page, release, err := s.newPage(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := (proto.EmulationSetDeviceMetricsOverride{Width: 1200, Height: 120, DeviceScaleFactor: 1}).Call(page); err != nil {
		return nil, err
	}
	if err := page.SetDocumentContent(doc); err != nil {
		return nil, err
	}
	_ = page.Timeout(5 * time.Second).WaitLoad()
	png, err := page.Timeout(10*time.Second).Screenshot(true, &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatPng})
	if err != nil {
		return nil, err
	}
	if len(png) == 0 {
		return nil, errors.New("evidenceshot: empty capture")
	}
	return png, nil
}

var sevColors = map[string]string{
	"critical": "#7a0916", "high": "#c62828", "medium": "#e07b00", "low": "#2e7d32", "info": "#546e7a",
}

func evidenceText(f store.Finding) (label, text string) {
	switch {
	case strings.TrimSpace(f.RawRequest) != "" && strings.TrimSpace(f.Evidence) != "":
		label, text = "Request / evidence", f.RawRequest+"\n\n"+f.Evidence
	case strings.TrimSpace(f.Evidence) != "":
		label, text = "Evidence", f.Evidence
	case strings.TrimSpace(f.RawRequest) != "":
		label, text = "Request", f.RawRequest
	default:
		label, text = "Details", f.Description
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r", ""), "\n")
	if len(lines) > maxEvidence {
		lines = append(lines[:maxEvidence:maxEvidence], fmt.Sprintf("... (%d more lines in the report text)", len(lines)-maxEvidence))
	}
	for i, l := range lines {
		if len(l) > 400 {
			lines[i] = l[:400] + " ..."
		}
	}
	return label, strings.Join(lines, "\n")
}

func renderCard(f store.Finding, target string, live []byte, liveErr error) string {
	esc := html.EscapeString
	sev := strings.ToLower(f.Severity)
	color := sevColors[sev]
	if color == "" {
		color = sevColors["info"]
	}
	affected := target
	if affected == "" {
		affected = f.URL
	}
	// Network findings name their port/service in a trailing "[21/tcp ...]".
	if affected == "" {
		if i := strings.LastIndex(f.Title, " ["); i > 0 && strings.HasSuffix(f.Title, "]") {
			affected = f.Title[i+2 : len(f.Title)-1]
		}
	}
	label, text := evidenceText(f)

	var b strings.Builder
	b.WriteString(`<!doctype html><html><head><meta charset="utf-8"><style>
*{box-sizing:border-box}body{margin:0;background:#eef1f5;font-family:"Segoe UI",Calibri,Arial,sans-serif;color:#1c2530}
.wrap{width:1200px;padding:28px}
.card{background:#fff;border:1px solid #d5dbe3;border-radius:10px;overflow:hidden;box-shadow:0 2px 6px rgba(20,30,50,.08)}
.top{display:flex;justify-content:space-between;align-items:center;background:#14213d;color:#fff;padding:12px 20px;font-size:13px;letter-spacing:.08em;text-transform:uppercase}
.pill{padding:4px 12px;border-radius:12px;font-weight:700;font-size:12px;color:#fff}
.body{padding:18px 22px 22px}
h1{font-size:22px;margin:0 0 12px;line-height:1.3}
table.meta{border-collapse:collapse;font-size:13.5px;margin-bottom:16px;width:100%}
table.meta td{padding:5px 10px;border:1px solid #e3e7ed;vertical-align:top}
table.meta td.k{width:150px;background:#f6f8fa;font-weight:600;color:#44505e}
.sect{font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:#44505e;margin:16px 0 8px}
.browser{border:1px solid #c9d0d9;border-radius:8px;overflow:hidden}
.bar{display:flex;align-items:center;gap:8px;background:#e9edf2;padding:8px 12px;border-bottom:1px solid #c9d0d9}
.dot{width:11px;height:11px;border-radius:50%;display:inline-block}
.addr{flex:1;background:#fff;border:1px solid #cfd6df;border-radius:14px;padding:4px 12px;font:13px Consolas,monospace;color:#25313d;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.browser img{display:block;width:100%}
.note{font-size:13px;color:#6b7785;background:#f6f8fa;border:1px dashed #c9d0d9;border-radius:8px;padding:10px 12px}
pre{margin:0;background:#0f1720;color:#d7e0ea;padding:14px 16px;border-radius:8px;font:12.5px/1.45 Consolas,"Courier New",monospace;white-space:pre-wrap;word-break:break-all}
.foot{font-size:11.5px;color:#7a8592;margin-top:12px}
</style></head><body><div class="wrap"><div class="card">`)
	fmt.Fprintf(&b, `<div class="top"><span>Security assessment &middot; evidence</span><span class="pill" style="background:%s">%s</span></div>`, color, esc(strings.ToUpper(sev)))
	b.WriteString(`<div class="body">`)
	fmt.Fprintf(&b, `<h1>%s</h1>`, esc(f.Title))
	b.WriteString(`<table class="meta">`)
	if affected != "" {
		fmt.Fprintf(&b, `<tr><td class="k">Affected</td><td>%s</td></tr>`, esc(affected))
	}
	status := "Reported"
	if f.Exploited {
		status = "Verified / exploited"
	}
	fmt.Fprintf(&b, `<tr><td class="k">Status</td><td>%s</td></tr>`, esc(status))
	fmt.Fprintf(&b, `<tr><td class="k">Detected by</td><td>%s</td></tr>`, esc(f.Source))
	fmt.Fprintf(&b, `<tr><td class="k">Captured</td><td>%s</td></tr>`, esc(time.Now().UTC().Format("2006-01-02 15:04 UTC")))
	b.WriteString(`</table>`)

	if target != "" {
		b.WriteString(`<div class="sect">Live browser capture</div>`)
		if len(live) > 0 {
			fmt.Fprintf(&b, `<div class="browser"><div class="bar"><span class="dot" style="background:#ff5f57"></span><span class="dot" style="background:#febc2e"></span><span class="dot" style="background:#28c840"></span><div class="addr">%s</div></div><img src="data:image/png;base64,%s"></div>`,
				esc(target), base64.StdEncoding.EncodeToString(live))
		} else {
			reason := "no response"
			if liveErr != nil {
				reason = liveErr.Error()
			}
			fmt.Fprintf(&b, `<div class="note">The affected URL %s could not be rendered in the browser at capture time (%s). The recorded evidence below is what the scanner observed.</div>`, esc(target), esc(reason))
		}
	}
	if strings.TrimSpace(text) != "" {
		fmt.Fprintf(&b, `<div class="sect">%s</div><pre>%s</pre>`, esc(label), esc(text))
	}
	b.WriteString(`<div class="foot">Captured automatically in a headless Chromium browser during the assessment.</div>`)
	b.WriteString(`</div></div></div></body></html>`)
	return b.String()
}
