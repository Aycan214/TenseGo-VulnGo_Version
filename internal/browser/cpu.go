package browser

import (
	"context"
	"net/url"
	"strings"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/profiler"
	"github.com/chromedp/chromedp"
)

// startCPUProfile samples the main thread from navigation on.
func startCPUProfile(ctx context.Context, t *chromedp.Target) error {
	if _, err := cdp.Call(ctx, t, profiler.Enable, cdp.Empty{}); err != nil {
		return err
	}
	if _, err := cdp.Call(ctx, t, profiler.SetSamplingInterval, profiler.SetSamplingIntervalParams{Interval: 500}); err != nil {
		return err
	}
	_, err := cdp.Call(ctx, t, profiler.Start, cdp.Empty{})
	return err
}

// stopCPUProfile returns the JavaScript execution time per script host, in
// milliseconds of the (throttled) main thread.
func stopCPUProfile(ctx context.Context) map[string]float64 {
	var out map[string]float64
	_ = chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		res, err := cdp.Call(ctx, t, profiler.Stop, cdp.Empty{})
		if err != nil || res.Profile == nil {
			return err
		}
		out = cpuByHost(res.Profile)
		return nil
	}))
	return out
}

// cpuByHost adds up each sample's time to the host of the script on top of
// the stack (self time).
func cpuByHost(p *profiler.Profile) map[string]float64 {
	host := map[int64]string{}
	for _, n := range p.Nodes {
		if n.CallFrame == nil || n.CallFrame.URL == "" {
			continue
		}
		if u, err := url.Parse(n.CallFrame.URL); err == nil && u.Host != "" {
			host[n.ID] = strings.ToLower(u.Hostname())
		}
	}
	out := map[string]float64{}
	for i, id := range p.Samples {
		if i >= len(p.TimeDeltas) {
			break
		}
		if h, ok := host[id]; ok {
			out[h] += float64(p.TimeDeltas[i]) / 1000
		}
	}
	return out
}
