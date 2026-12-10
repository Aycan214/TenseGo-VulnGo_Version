// Evaluated after the page settled: returns vitals, a WCAG AA contrast audit
// and the rendered DOM as JSON.
(() => {
  const v = window.__vulngo || { lcp: 0, fcp: 0, cls: 0, longTasks: [] };
  let tbt = 0;
  for (const [start, duration] of v.longTasks) {
    if (start >= v.fcp) tbt += Math.max(0, duration - 50);
  }

  const parse = (c) => {
    const m = /rgba?\(([^)]+)\)/.exec(c || '');
    if (!m) return null;
    const p = m[1].split(/[\s,\/]+/).filter(Boolean).map(Number);
    if (p.length < 3 || p.some(Number.isNaN)) return null;
    return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 };
  };
  const over = (top, bottom) => ({
    r: top.r * top.a + bottom.r * (1 - top.a),
    g: top.g * top.a + bottom.g * (1 - top.a),
    b: top.b * top.a + bottom.b * (1 - top.a),
    a: 1,
  });
  const lum = (c) => {
    const ch = (x) => { x /= 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); };
    return 0.2126 * ch(c.r) + 0.7152 * ch(c.g) + 0.0722 * ch(c.b);
  };
  const hex = (c) => '#' + [c.r, c.g, c.b].map((x) => Math.round(x).toString(16).padStart(2, '0')).join('');

  // The colour behind an element: stack background colours up to the first
  // opaque one. Background images, gradients and partial opacity make the
  // result unknowable, so such text is skipped (as axe-core reports it as
  // "needs review").
  const background = (el) => {
    const layers = [];
    for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
      const cs = getComputedStyle(n);
      if (cs.backgroundImage !== 'none' || parseFloat(cs.opacity) < 1) return null;
      const bg = parse(cs.backgroundColor);
      if (bg && bg.a > 0) {
        layers.push(bg);
        if (bg.a >= 1) break;
      }
    }
    let c = { r: 255, g: 255, b: 255, a: 1 };
    for (let i = layers.length - 1; i >= 0; i--) c = over(layers[i], c);
    return c;
  };

  const seen = new Set();
  const issues = [];
  let checked = 0, failing = 0, textChars = 0, smallChars = 0;
  if (document.body) {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node && checked < 2000; node = walker.nextNode()) {
      const text = node.nodeValue.replace(/\s+/g, ' ').trim();
      const el = node.parentElement;
      if (!text || !el || seen.has(el)) continue;
      seen.add(el);
      if (el.closest('script,style,noscript,template,svg,[aria-hidden="true"],button[disabled],input[disabled],select[disabled],textarea[disabled]')) continue;
      const cs = getComputedStyle(el);
      if (cs.visibility !== 'visible' || cs.display === 'none') continue;
      const rect = el.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2) continue; // visually hidden (sr-only)
      textChars += text.length;
      if (parseFloat(cs.fontSize) < 12) smallChars += text.length;
      const fg = parse(cs.color);
      const bg = background(el);
      if (!fg || !bg || fg.a === 0) continue;
      checked++;
      const color = fg.a < 1 ? over(fg, bg) : fg;
      const l1 = lum(color), l2 = lum(bg);
      const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
      const size = parseFloat(cs.fontSize);
      const bold = parseInt(cs.fontWeight, 10) >= 700;
      const need = size >= 24 || (bold && size >= 18.66) ? 3 : 4.5;
      if (ratio + 0.005 < need) {
        failing++;
        if (issues.length < 25) {
          issues.push({ text: text.slice(0, 40), ratio: Math.round(ratio * 100) / 100, fg: hex(color), bg: hex(bg), need });
        }
      }
    }
  }

  // --- Layout on this viewport ------------------------------------------
  // The layout viewport: mobile browsers zoom out to fit wide content, which
  // makes innerWidth grow with the page and hide the overflow.
  const vw = (document.documentElement && document.documentElement.clientWidth) || window.innerWidth;
  const vh = (document.documentElement && document.documentElement.clientHeight) || window.innerHeight;
  const describe = (el) => {
    let s = el.tagName.toLowerCase();
    if (el.id) return s + '#' + el.id;
    const cls = (typeof el.className === 'string' ? el.className : '').trim().split(/\s+/).filter(Boolean)[0];
    return cls ? s + '.' + cls : s;
  };
  const visible = (el, cs) => cs.display !== 'none' && cs.visibility === 'visible' && parseFloat(cs.opacity) > 0;

  // Horizontal overflow: the page is wider than the screen.
  const scrollWidth = document.documentElement ? document.documentElement.scrollWidth : vw;
  const wide = [];
  if (scrollWidth > vw + 2 && document.body) {
    for (const el of document.body.querySelectorAll('*')) {
      if (wide.length >= 3) break;
      const r = el.getBoundingClientRect();
      if (r.right > vw + 2 && r.width > 0 && r.width <= scrollWidth) {
        const cs = getComputedStyle(el);
        if (!visible(el, cs) || cs.position === 'fixed') continue;
        // Report the outermost offender, not every child inside it.
        if (!wide.some((w) => w.el.contains(el))) wide.push({ el, desc: describe(el) + ' (' + Math.round(r.right) + 'px)' });
      }
    }
  }

  // Tap targets below 24x24 CSS px (WCAG 2.2 SC 2.5.8), with the spacing
  // exception and inline links in running text exempt.
  const targets = [];
  if (document.body) {
    for (const el of document.body.querySelectorAll('a[href],button,input:not([type=hidden]),select,textarea,[role=button],[role=link],[onclick]')) {
      if (targets.length >= 400) break;
      const cs = getComputedStyle(el);
      if (!visible(el, cs) || el.closest('[aria-hidden="true"]')) continue;
      const r = el.getBoundingClientRect();
      if (r.width < 1 || r.height < 1 || r.bottom < 0 || r.top > vh * 3) continue;
      const inlineText = el.tagName === 'A' && cs.display === 'inline' && el.parentElement &&
        (el.parentElement.textContent || '').trim().length > (el.textContent || '').trim().length + 20;
      targets.push({ el, r, small: !inlineText && (r.width < 24 || r.height < 24) });
    }
  }
  const center = (r) => [r.left + r.width / 2, r.top + r.height / 2];
  const distToRect = ([x, y], r) => Math.hypot(Math.max(r.left - x, 0, x - r.right), Math.max(r.top - y, 0, y - r.bottom));
  const smallTargets = [];
  for (const a of targets) {
    if (!a.small) continue;
    const ca = center(a.r);
    const crowded = targets.some((b) => b !== a && (b.small ? Math.hypot(ca[0] - center(b.r)[0], ca[1] - center(b.r)[1]) < 24 : distToRect(ca, b.r) < 12));
    if (crowded) smallTargets.push(describe(a.el) + ' ' + Math.round(a.r.width) + 'x' + Math.round(a.r.height));
  }

  // A popup covering much of the first screen (cookie and consent banners are
  // legally required and allowed).
  let interstitial = '';
  if (document.body) {
    for (const el of document.body.querySelectorAll('div,section,aside,dialog,form')) {
      const cs = getComputedStyle(el);
      if ((cs.position !== 'fixed' && cs.position !== 'sticky') || !visible(el, cs)) continue;
      const r = el.getBoundingClientRect();
      const w = Math.max(0, Math.min(r.right, vw) - Math.max(r.left, 0));
      const h = Math.max(0, Math.min(r.bottom, vh) - Math.max(r.top, 0));
      const share = (w * h) / (vw * vh);
      if (share < 0.4) continue;
      const txt = (el.textContent || '').toLowerCase();
      if (/cookie|çerez|cerez|consent|kvkk|gdpr|privacy|gizlilik/.test(txt)) continue;
      if (txt.trim().length < 3 && !el.querySelector('img,iframe,video')) continue; // an empty layout layer
      interstitial = describe(el) + ' covers ' + Math.round(share * 100) + '% of the screen';
      break;
    }
  }

  // --- Images and fonts --------------------------------------------------
  const images = [];
  for (const img of document.images) {
    if (images.length >= 200) break;
    if (!img.complete || !img.naturalWidth || !img.currentSrc || img.currentSrc.startsWith('data:')) continue;
    const r = img.getBoundingClientRect();
    images.push({
      src: img.currentSrc, nw: img.naturalWidth, nh: img.naturalHeight,
      dw: Math.round(r.width), dh: Math.round(r.height), top: Math.round(r.top + window.scrollY),
      lazy: img.loading === 'lazy', hidden: r.width === 0 || r.height === 0,
    });
  }
  const blockingFonts = [];
  for (const sheet of document.styleSheets) {
    let rules;
    try { rules = sheet.cssRules; } catch (e) { rules = null; }
    if (!rules) {
      const href = sheet.href || '';
      if (/fonts\.googleapis\.com\/css/.test(href) && !/[?&]display=/.test(href)) blockingFonts.push('Google Fonts (' + href.split('?')[0] + ')');
      continue;
    }
    for (const rule of rules) {
      if (rule.type !== CSSRule.FONT_FACE_RULE) continue;
      const display = (rule.style.getPropertyValue('font-display') || '').trim();
      if (display === '' || display === 'auto' || display === 'block') {
        const family = (rule.style.getPropertyValue('font-family') || '').replace(/["']/g, '').trim();
        if (family && !blockingFonts.includes(family)) blockingFonts.push(family);
      }
    }
  }

  // Web storage: key names only, and whether a value has a token's shape
  // (a JWT, or a long random string under a token-like key). Values never
  // leave the page.
  const storage = [];
  for (const [area, store] of [['localStorage', window.localStorage], ['sessionStorage', window.sessionStorage]]) {
    try {
      for (let i = 0; i < store.length && storage.length < 40; i++) {
        const key = store.key(i);
        const val = String(store.getItem(key) || '');
        const jwt = /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/.test(val);
        const tokenKey = /token|jwt|auth|session|access|refresh|bearer|credential|api[_-]?key|secret/i.test(key);
        if (jwt || (tokenKey && val.length >= 16)) storage.push({area, key: key.slice(0, 80), jwt});
      }
    } catch (e) { /* storage blocked */ }
  }

  const html = document.documentElement ? document.documentElement.outerHTML : '';
  return JSON.stringify({
    url: location.href,
    title: document.title,
    lcp: v.lcp, fcp: v.fcp, cls: v.cls, tbt,
    contrast: issues, checked, failing,
    viewport: vw, visualWidth: window.visualViewport ? window.visualViewport.width : vw, scrollWidth, wide: wide.map((w) => w.desc),
    targets: targets.length, smallTargets: smallTargets.slice(0, 25), smallTargetCount: smallTargets.length,
    textChars, smallChars, interstitial, images, blockingFonts: blockingFonts.slice(0, 10), dpr: window.devicePixelRatio, storage,
    html: html.length > 3000000 ? html.slice(0, 3000000) : html,
  });
})()
