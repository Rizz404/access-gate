package main

import (
	"errors"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"
)

// ParseCIDR accepts "1.2.3.4", "1.2.3.0/24", "2001:db8::/32"; a bare IP becomes a host prefix.
func ParseCIDR(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, errors.New("IP/CIDR kosong")
	}
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, errors.New("pakai notasi IPv4 biasa, bukan ::ffff:")
	}
	return p.Masked(), nil
}

// ParseRulePath normalizes an entry's path prefix: "" -> "/", lowercased, no trailing slash.
func ParseRulePath(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "/", nil
	}
	if s[0] != '/' || strings.ContainsAny(s, `?#%;\`) || hasDotSegment(s) {
		return "", errors.New("path harus diawali / dan tanpa ? # % ; \\ atau ..")
	}
	return strings.ToLower(path.Clean(s)), nil
}

func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// cleanReqPath turns a raw (still percent-encoded) request path into the form rules are matched
// against. Anything a backend might resolve differently than we do (encoded slash/backslash,
// dot segments, path params, NUL) is reported as unknown, which fails closed for path rules.
// Matching is case-insensitive so /ADMIN cannot dodge an /admin rule on case-insensitive apps.
func cleanReqPath(raw string) (string, bool) {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	lower := strings.ToLower(raw)
	if raw == "" || raw[0] != '/' || strings.ContainsAny(raw, `\;`) ||
		strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
		return "", false
	}
	p, err := url.PathUnescape(raw)
	if err != nil || hasDotSegment(p) || strings.ContainsAny(p, `\;`) {
		return "", false
	}
	return strings.ToLower(path.Clean(p)), true
}

// pathCovers reports whether rule prefix rp applies to clean request path p, on segment
// boundaries: "/admin" covers "/admin" and "/admin/x" but not "/administrator".
func pathCovers(rp, p string) bool {
	return rp == "/" || p == rp || strings.HasPrefix(p, rp+"/")
}

type rule struct {
	prefix  netip.Prefix
	path    string
	expires int64 // unix seconds; 0 = never
}

// decide picks the longest rule path covering the request; only that path's active entries
// can allow it. Expired entries still claim their path so it never falls back to a broader
// rule. An unknown request path only passes sites whose rules are all "/".
func decide(rules []rule, a netip.Addr, rawPath string, now int64) bool {
	p, known := cleanReqPath(rawPath)
	best := ""
	for _, r := range rules {
		if !known && r.path != "/" {
			return false
		}
		if !known || pathCovers(r.path, p) {
			if len(r.path) > len(best) {
				best = r.path
			}
		}
	}
	for _, r := range rules {
		if r.path == best && (r.expires == 0 || r.expires > now) && r.prefix.Contains(a) {
			return true
		}
	}
	return false
}

// Allowed reports whether ip may access rawPath (percent-encoded, query allowed) on the site.
// Unknown/disabled site, bad IP, or store error -> false (fail-closed).
func (s *Store) Allowed(site, ip, rawPath string, now time.Time) (bool, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false, nil
	}
	rules, err := s.rules(site)
	if err != nil {
		return false, err
	}
	return decide(rules, a.Unmap(), rawPath, now.Unix()), nil
}
