package server

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"math"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// The words of a page that is captured, with their places. They serve the picture
// window only: suggestions, and hiding the same values in the texts of the copy.
// They never go to an agent or a model (docs/FINDING-PICTURES.md).

// pageWordsProbe runs after the picture was taken, in the isolated world of the
// capture. It is bounded, because the page can be of any size.
const pageWordsProbe = `(() => {
  const W = innerWidth, H = innerHeight, out = [], groups = new Map();
  let seen = 0, left = 200000;
  // Thai and others write a sentence without a space, so a box over a name in it needs
  // the place of each word.
  const unspaced = /[\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}\p{Script=Myanmar}\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u;
  let segmenter = null;
  try { segmenter = new Intl.Segmenter(undefined, { granularity: 'word' }); } catch {}
  const pieces = (word) => segmenter && unspaced.test(word) ? Array.from(segmenter.segment(word), (p) => [p.segment, p.index]) : [[word, 0]];
  const inView = (r) => r.width > 0 && r.height > 0 && r.right > 0 && r.bottom > 0 && r.left < W && r.top < H;
  const place = (r) => ({ x: r.left, y: r.top, w: r.width, h: r.height });
  const block = (el) => {
    while (el.parentElement && /^(inline|contents)$/.test(getComputedStyle(el).display)) el = el.parentElement;
    return el;
  };
  const short = (el) => el && el.childElementCount <= 3 && el.textContent.length <= 60 ? el.textContent.trim() : '';
  const label = (el) => {
    const before = short(el.previousElementSibling);
    if (before) return before;
    if (el.tagName === 'TD') {
      const table = el.closest('table'), head = table && table.rows[0] && table.rows[0].cells[el.cellIndex];
      if (head && head !== el && head.tagName === 'TH') return short(head);
    }
    return '';
  };
  const walk = (root) => {
    const tree = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    for (let n = tree.nextNode(); n; n = tree.nextNode()) {
      if (++seen > 40000 || out.length >= 6000 || left <= 0) return;
      if (n.nodeType === 1) {
        if (n.shadowRoot) walk(n.shadowRoot);
        if (/^(INPUT|TEXTAREA|SELECT)$/.test(n.tagName) && !/^(hidden|submit|button|reset|checkbox|radio|image|range|color|file)$/.test(n.type)) {
          const r = n.getBoundingClientRect();
          if (inView(r) && getComputedStyle(n).visibility !== 'hidden')
            left -= out[out.push({ t: n.type === 'password' ? '' : String(n.value || '').slice(0, 4000), f: n.type === 'password' ? 'password' : n.tagName === 'SELECT' ? 'select' : 'field', ...place(r) }) - 1].t.length;
        }
        continue;
      }
      const el = n.parentElement;
      if (!el || !/\S/.test(n.data) || /^(SCRIPT|STYLE|NOSCRIPT|TEMPLATE|OPTION|TEXTAREA)$/.test(el.tagName)) continue;
      const range = document.createRange();
      range.selectNodeContents(n);
      if (!inView(range.getBoundingClientRect()) || getComputedStyle(el).visibility === 'hidden') continue;
      const b = block(el);
      if (!groups.has(b)) groups.set(b, { id: groups.size + 1, label: label(b), space: false });
      const g = groups.get(b), text = n.data.slice(0, 20000), word = /\S+/g;
      let end = 0;
      for (let m = word.exec(text); m && out.length < 6000 && left > 0; m = word.exec(text)) {
        let space = g.space || m.index > end;
        g.space = false;
        end = m.index + m[0].length;
        for (const [piece, at] of pieces(m[0])) {
          if (out.length >= 6000 || left <= 0) return;
          range.setStart(n, m.index + at);
          range.setEnd(n, m.index + at + piece.length);
          const r = range.getBoundingClientRect();
          if (inView(r)) {
            out.push({ t: piece.slice(0, 4000), g: g.id, s: space, l: g.label.slice(0, 60), ...place(r) });
            left -= Math.min(piece.length, 4000);
          }
          space = false;
        }
      }
      g.space = end < text.length;
    }
  };
  walk(document);
  return JSON.stringify({ width: W, words: out });
})()`

// pageWords reads the words of the page. It gives nil when the page does not
// answer: a picture without suggestions is better than no picture.
func pageWords(ctx context.Context, conn *cdpConn, sid string, world int64, cssWidth float64, picture []byte) []db.PictureWord {
	ctx, cancel := context.WithTimeout(ctx, captureWordsTimeout)
	defer cancel()
	raw, err := conn.Call(ctx, sid, "Runtime.evaluate", map[string]any{"expression": pageWordsProbe, "contextId": world, "returnByValue": true, "timeout": captureWordsTimeout.Milliseconds() - 200})
	if err != nil {
		return nil
	}
	var result struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(picture))
	if err != nil || json.Unmarshal(raw, &result) != nil {
		return nil
	}
	return parsePageWords(result.Result.Value, float64(cfg.Width)/max(1, cssWidth), cfg.Width, cfg.Height)
}

// parsePageWords turns places on the page into pixels of the picture and drops
// what is not on it.
func parsePageWords(raw string, scale float64, width, height int) []db.PictureWord {
	var page struct {
		Words []struct {
			Text  string  `json:"t"`
			X     float64 `json:"x"`
			Y     float64 `json:"y"`
			W     float64 `json:"w"`
			H     float64 `json:"h"`
			Group int     `json:"g"`
			Space bool    `json:"s"`
			Label string  `json:"l"`
			Field string  `json:"f"`
		} `json:"words"`
	}
	if json.Unmarshal([]byte(raw), &page) != nil {
		return nil
	}
	cut := func(s string) string {
		if r := []rune(s); len(r) > db.MaxPictureWordLength {
			return string(r[:db.MaxPictureWordLength])
		}
		return s
	}
	at := func(v float64, limit int) int { return int(math.Round(min(max(v*scale, 0), float64(limit)))) }
	out := []db.PictureWord{}
	left := db.MaxPictureText
	for _, w := range page.Words {
		x1, y1, x2, y2 := at(w.X, width), at(w.Y, height), at(w.X+w.W, width), at(w.Y+w.H, height)
		if x2 <= x1 || y2 <= y1 {
			continue
		}
		if len(out) >= db.MaxPictureWords || left <= 0 {
			break
		}
		text := cut(w.Text)
		left -= utf8.RuneCountInString(text)
		out = append(out, db.PictureWord{Text: text, X: x1, Y: y1, W: x2 - x1, H: y2 - y1, Group: w.Group, Space: w.Space, Label: cut(w.Label), Field: w.Field})
	}
	return out
}
