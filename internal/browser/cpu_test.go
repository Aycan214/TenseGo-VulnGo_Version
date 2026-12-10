package browser

import (
	"testing"

	"github.com/chromedp/cdproto/profiler"
	"github.com/chromedp/cdproto/runtime"
)

func TestCPUByHost(t *testing.T) {
	p := &profiler.Profile{
		Nodes: []*profiler.ProfileNode{
			{ID: 1, CallFrame: &runtime.CallFrame{FunctionName: "(root)"}},
			{ID: 2, CallFrame: &runtime.CallFrame{URL: "https://www.googletagmanager.com/gtm.js?id=GTM-X"}},
			{ID: 3, CallFrame: &runtime.CallFrame{URL: "https://shop.example.com/app.js"}},
			{ID: 4, CallFrame: &runtime.CallFrame{FunctionName: "(idle)"}},
		},
		Samples:    []int64{2, 2, 3, 4, 2},
		TimeDeltas: []int64{100000, 200000, 50000, 900000, 100000},
	}
	got := cpuByHost(p)
	if got["www.googletagmanager.com"] != 400 || got["shop.example.com"] != 50 || len(got) != 2 {
		t.Errorf("cpu by host = %v", got)
	}
}
