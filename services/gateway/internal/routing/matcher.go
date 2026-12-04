package routing

import (
	"net"
	"strings"
)

// MatchedRoute holds the matched Route and any extracted path parameters.
type MatchedRoute struct {
	Route         *Route
	PathParams    map[string]string
	EffectivePath string
}

type matchCandidate struct {
	route       Route
	params      map[string]string
	hostScore   int
	methodScore int
	isWildcard  bool
	exactCount  int
	paramCount  int
}

// MatchRoute deterministically selects the highest-specificity active route matching (host, method, path).
func MatchRoute(snap *TenantSnapshot, host, method, reqPath string) (*MatchedRoute, bool) {
	if snap == nil || len(snap.Routes) == 0 {
		return nil, false
	}

	normHost := normalizeHost(host)
	normMethod := strings.ToUpper(strings.TrimSpace(method))
	normPath := normalizePath(reqPath)
	pathSegs := splitSegments(normPath)

	var best *matchCandidate

	for i := range snap.Routes {
		rt := snap.Routes[i]
		if !rt.IsActive {
			continue
		}

		hostScore := matchHost(rt.Host, normHost)
		if hostScore == 0 {
			continue
		}

		methodScore := matchMethod(rt.HTTPMethod, normMethod)
		if methodScore == 0 {
			continue
		}

		params, isWildcard, exactCount, paramCount, ok := matchPathSegments(rt.PathPattern, pathSegs)
		if !ok {
			continue
		}

		cand := &matchCandidate{
			route:       rt,
			params:      params,
			hostScore:   hostScore,
			methodScore: methodScore,
			isWildcard:  isWildcard,
			exactCount:  exactCount,
			paramCount:  paramCount,
		}

		if best == nil || isBetterCandidate(cand, best) {
			best = cand
		}
	}

	if best == nil {
		return nil, false
	}

	rtCopy := best.route
	return &MatchedRoute{
		Route:         &rtCopy,
		PathParams:    best.params,
		EffectivePath: normPath,
	}, true
}

func isBetterCandidate(a, b *matchCandidate) bool {
	if a.hostScore != b.hostScore {
		return a.hostScore > b.hostScore
	}
	if a.methodScore != b.methodScore {
		return a.methodScore > b.methodScore
	}
	if a.isWildcard != b.isWildcard {
		return !a.isWildcard
	}
	if a.exactCount != b.exactCount {
		return a.exactCount > b.exactCount
	}
	if a.paramCount != b.paramCount {
		return a.paramCount > b.paramCount
	}
	return a.route.RouteID.String() < b.route.RouteID.String()
}

func normalizeHost(host string) string {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" {
		return ""
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		return parsedHost
	}
	return h
}

func normalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func splitSegments(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func matchHost(routeHost, reqHost string) int {
	rh := normalizeHost(routeHost)
	if rh == "" || rh == "*" {
		return 1
	}
	if rh == reqHost {
		return 2
	}
	return 0
}

func matchMethod(routeMethod, reqMethod string) int {
	rm := strings.ToUpper(strings.TrimSpace(routeMethod))
	if rm == "" || rm == "*" || rm == "ANY" {
		return 1
	}
	if rm == reqMethod {
		return 2
	}
	return 0
}

func matchPathSegments(pattern string, reqSegs []string) (map[string]string, bool, int, int, bool) {
	patSegs := splitSegments(normalizePath(pattern))
	if len(patSegs) == 0 {
		if len(reqSegs) == 0 {
			return nil, false, 0, 0, true
		}
		return nil, false, 0, 0, false
	}

	var params map[string]string
	exactCount := 0
	paramCount := 0

	for i, seg := range patSegs {
		if seg == "*" || seg == "**" {
			// Wildcard must be the trailing segment to match the remainder of the path.
			if i != len(patSegs)-1 {
				return nil, false, 0, 0, false
			}
			return params, true, exactCount, paramCount, true
		}

		if i >= len(reqSegs) {
			return nil, false, 0, 0, false
		}

		if name, isParam := extractParamName(seg); isParam {
			if reqSegs[i] == "" {
				return nil, false, 0, 0, false
			}
			if params == nil {
				params = make(map[string]string)
			}
			params[name] = reqSegs[i]
			paramCount++
			continue
		}

		if seg != reqSegs[i] {
			return nil, false, 0, 0, false
		}
		exactCount++
	}

	if len(reqSegs) != len(patSegs) {
		return nil, false, 0, 0, false
	}
	return params, false, exactCount, paramCount, true
}

func extractParamName(seg string) (string, bool) {
	if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && len(seg) > 2 {
		return seg[1 : len(seg)-1], true
	}
	if strings.HasPrefix(seg, ":") && len(seg) > 1 {
		return seg[1:], true
	}
	return "", false
}
