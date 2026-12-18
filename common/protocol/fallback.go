package protocol

// InheritFallbacks fills gaps at config load time. A named scope prefers its
// own ALPN default over a global rule. Process all of the local defaults
// before merging any global paths, so map iteration cannot change priority.
func InheritFallbacks[T any](table map[string]map[string]map[string]*T) {
	global := table[""]
	fill := func(dst, src map[string]*T) {
		for path, rule := range src {
			if dst[path] == nil {
				dst[path] = rule
			}
		}
	}
	for name, protocols := range table {
		if name != "" {
			for alpn := range global {
				if protocols[alpn] == nil {
					protocols[alpn] = make(map[string]*T)
				}
			}
		}
		for alpn, paths := range protocols {
			if alpn != "" {
				fill(paths, protocols[""])
			}
		}
	}
	for name, protocols := range table {
		if name == "" {
			continue
		}
		for alpn, paths := range protocols {
			defaults := global[alpn]
			if defaults == nil {
				// A named HTTP path may be the only rule with this ALPN.
				defaults = global[""]
			}
			fill(paths, defaults)
		}
	}
}

// SharedTCPMatch is installed before Start only by the embedded host. It
// knows which local destinations are managed HTTP/2 and native TCP members.
type SharedTCPMatch func(h2, native string, first []byte) bool

func SharedTCPPaths[T interface {
	GetDest() string
	GetXver() uint64
}](protocols map[string]map[string]T, first []byte, match SharedTCPMatch) map[string]T {
	h2 := protocols["h2"]
	plain := protocols["http/1.1"]
	if plain == nil {
		plain = protocols[""]
	}
	h, ok := h2[""]
	n, found := plain[""]
	if ok && found && h.GetXver() == 1 && n.GetXver() == 1 && match(h.GetDest(), n.GetDest(), first) {
		return plain
	}
	return h2
}
