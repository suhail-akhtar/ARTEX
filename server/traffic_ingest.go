package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/traffic"
)

// Ingest caps: a browser tab can produce a burst of entries, but the ingest
// path is meant for deliberate operator captures, not bulk sync. Bodies are
// truncated server-side as a second line of defense behind the extension's
// own caps.
const (
	maxIngestBatch    = 50
	maxIngestBodySize = 256 << 10 // 256 KiB per body
)

// ingestTraffic accepts exchanges captured outside the MITM proxy (currently
// the browser extension) into the global traffic store, so operator-driven
// authenticated browsing becomes evidence the same way proxy traffic is.
func (s *Server) ingestTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic store is not available")
		return
	}
	var req struct {
		Exchanges []traffic.ExternalExchange `json:"exchanges"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.Exchanges) == 0 {
		writeErr(w, 400, "empty exchanges")
		return
	}
	if len(req.Exchanges) > maxIngestBatch {
		writeErr(w, 400, "too many exchanges in one batch")
		return
	}

	ingested, failed, skipped := 0, 0, 0
	for _, e := range req.Exchanges {
		// The extension captures everything its tab sends, so opening the
		// ARTEX UI in a captured tab would store the panel's own API calls,
		// session token included, where agents read traffic. Those are
		// never stored.
		if s.ownPanelExchange(r, e) {
			skipped++
			continue
		}
		e.RequestBody = truncateBody(e.RequestBody)
		e.ResponseBody = truncateBody(e.ResponseBody)
		if err := tr.RecordExternal(e); err != nil {
			failed++
			continue
		}
		ingested++
	}
	writeJSON(w, 200, map[string]any{"ingested": ingested, "failed": failed, "skipped": skipped})
}

// ownPanelExchange reports whether a captured exchange is a request to this
// ARTEX panel: its URL names the host the ingest request itself reached, or
// it carries a valid ARTEX session token.
func (s *Server) ownPanelExchange(r *http.Request, e traffic.ExternalExchange) bool {
	if u, err := url.Parse(strings.TrimSpace(e.URL)); err == nil && u.Host != "" && r.Host != "" {
		if strings.EqualFold(hostWithPort(u.Host, u.Scheme), hostWithPort(r.Host, requestScheme(r))) {
			return true
		}
	}
	for name, value := range e.RequestHeaders {
		if !strings.EqualFold(name, "Authorization") {
			continue
		}
		scheme, token, ok := strings.Cut(strings.TrimSpace(value), " ")
		if ok && strings.EqualFold(scheme, "Bearer") {
			if _, valid := parseSessionJWT(strings.TrimSpace(token), s.jwtKey); valid {
				return true
			}
		}
	}
	return false
}

func requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func truncateBody(s string) string {
	if len(s) <= maxIngestBodySize {
		return s
	}
	cut := maxIngestBodySize
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut-- // never split a multi-byte rune
	}
	return s[:cut] + "\n... [truncated by ingest]"
}
