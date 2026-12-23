package accesslog

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"imuslab.com/zoraxy/mod/utils"
)

const timeFormat = "2006-01-02 15:04:05"

var errTime = errors.New("invalid time, use YYYY-MM-DD hh:mm:ss")

// parseTime reads a time in the time zone of the server, the same as in the log
func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.ParseInLocation(timeFormat, s, time.Local)
	if err != nil {
		return t, errTime
	}
	return t, nil
}

func parseFilter(values url.Values) (Filter, error) {
	get := func(key string) string { return strings.TrimSpace(values.Get(key)) }
	filter := Filter{
		IP:     get("filter_ip"),
		Path:   get("filter_path"),
		Origin: get("filter_origin"),
		Method: get("filter_method"),
		Status: get("filter_status"),
		Type:   get("filter_type"),
	}
	var err error
	if filter.Start, err = parseTime(get("time_start")); err != nil {
		return filter, err
	}
	if filter.End, err = parseTime(get("time_end")); err != nil {
		return filter, err
	}
	if !filter.End.IsZero() {
		filter.End = filter.End.Add(time.Second) // The last second is included
	}
	return filter, nil
}

func parseNumber(values url.Values, key string, fallback int) (int, error) {
	s := values.Get(key)
	if s == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, errors.New("invalid " + key)
	}
	return n, nil
}

func respond(w http.ResponseWriter, result any, err error) {
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	js, err := json.Marshal(result)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	utils.SendJSONResponse(w, string(js))
}

// HandleFiles lists the files of the access log, newest first
func (l *Log) HandleFiles(w http.ResponseWriter, r *http.Request) {
	files, err := l.Files()
	respond(w, files, err)
}

// HandleEntries returns a page of entries.
// GET: file, page, pageSize, sortField, sortOrder (asc or desc), time_start, time_end,
// filter_ip, filter_path, filter_status, filter_method, filter_origin, filter_type
func (l *Log) HandleEntries(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	filter, err := parseFilter(values)
	page, pageErr := parseNumber(values, "page", 1)
	pageSize, sizeErr := parseNumber(values, "pageSize", 50)
	if err = errors.Join(err, pageErr, sizeErr); err != nil {
		respond(w, nil, err)
		return
	}
	result, err := l.Query(Query{
		File:      values.Get("file"),
		Filter:    filter,
		SortField: values.Get("sortField"),
		Ascending: values.Get("sortOrder") == "asc",
		Page:      page,
		PageSize:  pageSize,
	})
	respond(w, result, err)
}

// HandleSites returns the traffic per requested host. GET: file, time_start, time_end, filter_*
func (l *Log) HandleSites(w http.ResponseWriter, r *http.Request) {
	filter, err := parseFilter(r.URL.Query())
	if err != nil {
		respond(w, nil, err)
		return
	}
	result, err := l.Sites(r.URL.Query().Get("file"), filter)
	respond(w, result, err)
}
