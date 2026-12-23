package accesslog

import (
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Filter selects entries, empty fields match everything
type Filter struct {
	IP     string // Part of the client address
	Path   string // Part of the path
	Origin string // Part of the requested host
	Method string
	Status string // A code such as 404, or a class such as 4xx
	Type   string // Part of the router type
	Start  time.Time
	End    time.Time // Not included
}

func (f *Filter) match(e *Entry) bool {
	return (f.Start.IsZero() || !e.time.Before(f.Start)) &&
		(f.End.IsZero() || e.time.Before(f.End)) &&
		strings.Contains(e.ClientIP, f.IP) &&
		strings.Contains(e.Path, f.Path) &&
		strings.Contains(e.Origin, strings.ToLower(f.Origin)) &&
		strings.Contains(e.RouterType, f.Type) &&
		(f.Method == "" || strings.EqualFold(e.Method, f.Method)) &&
		f.matchStatus(e.StatusCode)
}

func (f *Filter) matchStatus(code int) bool {
	if f.Status == "" {
		return true
	}
	if len(f.Status) == 3 && strings.HasSuffix(strings.ToLower(f.Status), "xx") {
		return strconv.Itoa(code/100) == f.Status[:1]
	}
	return strconv.Itoa(code) == f.Status
}

// Query is a request for a page of entries
type Query struct {
	File      string // Name of a file, "" for all of them
	Filter    Filter
	SortField string // JSON name of a field of Entry
	Ascending bool
	Page      int // The first page is 1
	PageSize  int
}

// Result is a page of entries
type Result struct {
	Entries    []*Entry `json:"entries"`
	Total      int      `json:"total"`
	Page       int      `json:"page"`
	PageSize   int      `json:"pageSize"`
	TotalPages int      `json:"totalPages"`
	Truncated  bool     `json:"truncated"` // The log is larger than what is read for one request
	Skipped    int      `json:"skipped"`   // Lines that could not be read
}

const (
	maxPageSize = 500
	maxDepth    = 50000 // Entries kept in memory to find a page
)

var (
	errPage = errors.New("page is out of range, use a filter to find older entries")
	errSort = errors.New("unknown sort field")
)

// compareBy returns the order of two entries by field, nil if there is no such field
func compareBy(field string) func(a, b *Entry) int {
	text := func(get func(*Entry) string) func(a, b *Entry) int {
		return func(a, b *Entry) int { return strings.Compare(get(a), get(b)) }
	}
	number := func(get func(*Entry) float64) func(a, b *Entry) int {
		return func(a, b *Entry) int {
			switch x, y := get(a), get(b); {
			case x < y:
				return -1
			case x > y:
				return 1
			}
			return 0
		}
	}
	switch field {
	case "", "timestamp":
		return func(a, b *Entry) int { return a.time.Compare(b.time) }
	case "origin":
		return text(func(e *Entry) string { return e.Origin })
	case "client_ip":
		return text(func(e *Entry) string { return e.ClientIP })
	case "method":
		return text(func(e *Entry) string { return e.Method })
	case "path":
		return text(func(e *Entry) string { return e.Path })
	case "user_agent":
		return text(func(e *Entry) string { return e.UserAgent })
	case "router_type":
		return text(func(e *Entry) string { return e.RouterType })
	case "status_code":
		return number(func(e *Entry) float64 { return float64(e.StatusCode) })
	case "bytes":
		return number(func(e *Entry) float64 { return float64(e.Bytes) })
	case "request_time":
		return number(func(e *Entry) float64 { return e.RequestTime })
	}
	return nil
}

// Query returns a page of the entries that match. It keeps only the entries up to
// that page in memory, not the whole log.
func (l *Log) Query(q Query) (*Result, error) {
	if q.Page < 1 || q.PageSize < 1 || q.PageSize > maxPageSize || q.Page > maxDepth/q.PageSize {
		return nil, errPage
	}
	compare := compareBy(q.SortField)
	if compare == nil {
		return nil, errSort
	}

	depth := q.Page * q.PageSize
	best := []*Entry{}
	total := 0
	keepBest := func() {
		sort.Slice(best, func(i, j int) bool {
			c := compare(best[i], best[j])
			if q.Ascending {
				c = -c
			}
			if c != 0 {
				return c > 0
			}
			return best[i].seq > best[j].seq // Newest first if they are equal
		})
		if len(best) > depth {
			clear(best[depth:])
			best = best[:depth]
		}
	}
	scanned, err := l.scan(q.File, &q.Filter, func(e *Entry) {
		total++
		best = append(best, e)
		if len(best) >= 2*depth+1000 {
			keepBest()
		}
	})
	if err != nil {
		return nil, err
	}
	keepBest()

	page := best[min((q.Page-1)*q.PageSize, len(best)):]
	return &Result{
		Entries:    page,
		Total:      total,
		Page:       q.Page,
		PageSize:   q.PageSize,
		TotalPages: (total + q.PageSize - 1) / q.PageSize,
		Truncated:  scanned.Truncated,
		Skipped:    scanned.Skipped,
	}, nil
}

/*
	Statistics per site
*/

// Site is the traffic of one requested host
type Site struct {
	Host         string  `json:"host"`
	Requests     int     `json:"requests"`
	Clients      int     `json:"clients"` // Different client addresses
	Bytes        int64   `json:"bytes"`
	ClientErrors int     `json:"client_errors"` // 4xx
	ServerErrors int     `json:"server_errors"` // 5xx
	AverageTime  float64 `json:"average_time"`  // Seconds, without upgraded connections

	timed   int
	seconds float64
	clients map[string]struct{}
}

// SiteResult holds the sites with the most requests first
type SiteResult struct {
	Sites          []*Site `json:"sites"`
	Truncated      bool    `json:"truncated"`
	ClientsLimited bool    `json:"clients_limited"` // There were more clients than are counted
}

const (
	// Anyone can send a request with any host name, so do not keep all of them
	maxSites   = 1000
	maxClients = 200000
	otherSites = "(other)"
)

// Sites counts the entries that match by requested host
func (l *Log) Sites(file string, filter Filter) (*SiteResult, error) {
	result := &SiteResult{Sites: []*Site{}}
	sites := map[string]*Site{}
	clients := 0
	scanned, err := l.scan(file, &filter, func(e *Entry) {
		host := e.Origin
		if sites[host] == nil && len(sites) >= maxSites {
			host = otherSites
		}
		site := sites[host]
		if site == nil {
			site = &Site{Host: host, clients: map[string]struct{}{}}
			sites[host] = site
		}
		site.Requests++
		site.Bytes += e.Bytes
		switch e.StatusCode / 100 {
		case 4:
			site.ClientErrors++
		case 5:
			site.ServerErrors++
		}
		if e.StatusCode != 101 {
			site.timed++
			site.seconds += e.RequestTime
		}
		if _, known := site.clients[e.ClientIP]; !known && e.ClientIP != "" {
			if clients >= maxClients {
				result.ClientsLimited = true
				return
			}
			site.clients[e.ClientIP] = struct{}{}
			clients++
		}
	})
	if err != nil {
		return nil, err
	}
	for _, site := range sites {
		site.Clients = len(site.clients)
		if site.timed > 0 {
			site.AverageTime = site.seconds / float64(site.timed)
		}
		result.Sites = append(result.Sites, site)
	}
	sort.Slice(result.Sites, func(i, j int) bool {
		a, b := result.Sites[i], result.Sites[j]
		if a.Requests != b.Requests {
			return a.Requests > b.Requests
		}
		return a.Host < b.Host
	})
	result.Truncated = scanned.Truncated
	return result, nil
}
