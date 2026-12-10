// Injected before any page script: records Core Web Vitals entries.
(() => {
  if (window.__vulngo) return;
  const v = (window.__vulngo = { lcp: 0, fcp: 0, cls: 0, longTasks: [] });
  const observe = (type, fn) => {
    try {
      new PerformanceObserver((list) => list.getEntries().forEach(fn)).observe({ type, buffered: true });
    } catch (e) {}
  };
  observe('largest-contentful-paint', (e) => { v.lcp = Math.max(v.lcp, e.startTime); });
  observe('paint', (e) => { if (e.name === 'first-contentful-paint') v.fcp = e.startTime; });
  // CLS: the largest session window (shifts less than 1 s apart, at most 5 s).
  let session = 0, first = 0, last = 0;
  observe('layout-shift', (e) => {
    if (e.hadRecentInput) return;
    if (session && e.startTime - last < 1000 && e.startTime - first < 5000) {
      session += e.value;
    } else {
      session = e.value;
      first = e.startTime;
    }
    last = e.startTime;
    v.cls = Math.max(v.cls, session);
  });
  observe('longtask', (e) => { v.longTasks.push([e.startTime, e.duration]); });
})();
