# Third-party notices

vulngo includes or links the following third-party software. Each is used
under its own license; full license texts are in the respective projects
(Go modules: `go mod download -json <module>`; axe-core: `internal/browser/axe/`).

## Embedded JavaScript

| Component | Version | License | Source |
|---|---|---|---|
| axe-core (Deque Systems), embedded unmodified as `internal/browser/axe/axe.min.js` | 4.14.1 | MPL-2.0 (bundled dependencies: MIT and others, see `internal/browser/axe/LICENSE-3RD-PARTY.txt`) | https://github.com/dequelabs/axe-core |

The MPL-2.0 covers the axe-core file itself, not vulngo: the file is unmodified,
and its source code is available at the link above.

## Go modules compiled into the vulngo binary

| Module | Version | License |
|---|---|---|
| github.com/atotto/clipboard | v0.1.4 | BSD-3-Clause |
| github.com/aymanbagabas/go-osc52/v2 | v2.0.1 | MIT |
| github.com/charmbracelet/bubbles | v1.0.0 | MIT |
| github.com/charmbracelet/bubbletea | v1.3.10 | MIT |
| github.com/charmbracelet/colorprofile | v0.4.1 | MIT |
| github.com/charmbracelet/lipgloss | v1.1.0 | MIT |
| github.com/charmbracelet/x/ansi | v0.11.6 | MIT |
| github.com/charmbracelet/x/cellbuf | v0.0.15 | MIT |
| github.com/charmbracelet/x/term | v0.2.2 | MIT |
| github.com/chromedp/cdproto | v0.161.4 | MIT |
| github.com/chromedp/chromedp | v0.24.8 | MIT |
| github.com/clipperhouse/displaywidth | v0.9.0 | MIT |
| github.com/clipperhouse/stringish | v0.1.1 | MIT |
| github.com/clipperhouse/uax29/v2 | v2.5.0 | MIT |
| github.com/erikgeiser/coninput | v0.0.0-20211004153227-1c3628e74d0f | MIT |
| github.com/go-json-experiment/json | v0.0.0-20260213210345-44df1a37e875 | BSD-3-Clause |
| github.com/lucasb-eyer/go-colorful | v1.3.0 | MIT |
| github.com/mattn/go-isatty | v0.0.20 | MIT |
| github.com/mattn/go-localereader | v0.0.1 | MIT |
| github.com/mattn/go-runewidth | v0.0.19 | MIT |
| github.com/muesli/ansi | v0.0.0-20230316100256-276c6243b2f6 | MIT |
| github.com/muesli/cancelreader | v0.2.2 | MIT |
| github.com/muesli/termenv | v0.16.0 | MIT |
| github.com/rivo/uniseg | v0.4.7 | MIT |
| github.com/xo/terminfo | v0.0.0-20220910002029-abceb7e1c41e | MIT |
| golang.org/x/sys | v0.50.0 | BSD-3-Clause |
| golang.org/x/term | v0.48.0 | BSD-3-Clause |
| golang.org/x/text | v0.3.8 | BSD-3-Clause |

## Runtime (not distributed)

Browser mode drives a Chrome, Edge or Chromium that is already installed on
the machine; no browser is bundled.
