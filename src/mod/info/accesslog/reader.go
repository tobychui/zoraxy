// Package accesslog reads the JSON access log: it filters, sorts and counts its entries.
// It only reads files, writing them is the job of the logger package.
package accesslog

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"
)

const (
	currentFile = "access.log"
	maxLineSize = 1 << 20

	// defaultMaxBytes is the amount of uncompressed log read for one request, newest file first
	defaultMaxBytes = 256 << 20
)

var archiveName = regexp.MustCompile(`^access\.(\d{8}-\d{6})\.log(\.gz)?$`)

// ErrUnknownFile is returned for a name that is not a file of the access log
var ErrUnknownFile = errors.New("no such access log file")

// Log is the access log in a folder
type Log struct {
	Folder   string
	MaxBytes int64 // Uncompressed bytes to read for one request, 0 for the default
}

// File is a file of the access log
type File struct {
	Name   string
	Size   int64
	Closed time.Time // Time of the rotation, zero for the current file
}

// value is a JSON string or number. The log has strings, other writers may use numbers.
type value string

func (v *value) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*v = value(s)
		return nil
	}
	if bytes.Equal(data, []byte("null")) {
		return nil
	}
	*v = value(data)
	return nil
}

func (v value) int() int64 {
	n, _ := strconv.ParseInt(string(v), 10, 64)
	return n
}

func (v value) float() float64 {
	f, _ := strconv.ParseFloat(string(v), 64)
	return f
}

// line is an entry as it is in the file. Unknown fields are ignored, so a field
// can be added to the log without a change here.
type line struct {
	Timestamp    string `json:"timestamp"`
	ClientIP     string `json:"client_ip"`
	Method       string `json:"method"`
	Path         string `json:"path"`
	Protocol     string `json:"protocol"`
	Status       value  `json:"status"`
	Bytes        value  `json:"bytes"`
	Host         string `json:"host"`
	Referrer     string `json:"referrer"`
	UserAgent    string `json:"user_agent"`
	RemoteUser   string `json:"remote_user"`
	RequestTime  value  `json:"request_time"`
	UpstreamTime value  `json:"upstream_time"`
	Type         string `json:"type"`
	Upstream     string `json:"upstream"`
}

// Entry is a request of the access log
type Entry struct {
	Timestamp    string  `json:"timestamp"`
	RouterType   string  `json:"router_type"`
	Origin       string  `json:"origin"`
	ClientIP     string  `json:"client_ip"`
	UserAgent    string  `json:"user_agent"`
	Method       string  `json:"method"`
	Path         string  `json:"path"`
	StatusCode   int     `json:"status_code"`
	Bytes        int64   `json:"bytes"`
	RequestTime  float64 `json:"request_time"`
	UpstreamTime float64 `json:"upstream_time"`
	Protocol     string  `json:"protocol"`
	Referrer     string  `json:"referrer"`
	RemoteUser   string  `json:"remote_user"`
	Upstream     string  `json:"upstream"`

	time time.Time
	seq  int64 // Position in the log, the newest entry has the highest
}

// parseLine returns nil for anything that is not a request
func parseLine(data []byte) *Entry {
	var l line
	if err := json.Unmarshal(data, &l); err != nil {
		return nil
	}
	t, err := time.Parse(time.RFC3339, l.Timestamp)
	if err != nil || l.Method == "" {
		return nil
	}
	return &Entry{
		Timestamp:    l.Timestamp,
		RouterType:   l.Type,
		Origin:       l.Host,
		ClientIP:     l.ClientIP,
		UserAgent:    l.UserAgent,
		Method:       l.Method,
		Path:         l.Path,
		StatusCode:   int(l.Status.int()),
		Bytes:        l.Bytes.int(),
		RequestTime:  l.RequestTime.float(),
		UpstreamTime: l.UpstreamTime.float(),
		Protocol:     l.Protocol,
		Referrer:     l.Referrer,
		RemoteUser:   l.RemoteUser,
		Upstream:     l.Upstream,
		time:         t,
	}
}

// Files returns the files of the access log, newest first
func (l *Log) Files() ([]File, error) {
	items, err := os.ReadDir(l.Folder)
	if err != nil {
		return nil, err
	}
	files := []File{}
	for _, item := range items {
		match := archiveName.FindStringSubmatch(item.Name())
		if match == nil && item.Name() != currentFile {
			continue
		}
		info, err := item.Info()
		if err != nil || !info.Mode().IsRegular() {
			// Removed by the rotation in the meantime, or a link to somewhere else
			continue
		}
		file := File{Name: item.Name(), Size: info.Size()}
		if match != nil {
			if file.Closed, err = time.ParseInLocation("20060102-150405", match[1], time.Local); err != nil {
				continue
			}
		}
		files = append(files, file)
	}
	sort.Slice(files, func(i, j int) bool {
		a, b := files[i], files[j]
		if a.Closed.IsZero() != b.Closed.IsZero() {
			return a.Closed.IsZero()
		}
		if !a.Closed.Equal(b.Closed) {
			return a.Closed.After(b.Closed)
		}
		return a.Name < b.Name
	})
	return withoutHalfCompressed(files), nil
}

// withoutHalfCompressed removes archives that are being compressed, their
// uncompressed file is still there until that is finished
func withoutHalfCompressed(files []File) []File {
	names := map[string]bool{}
	for _, file := range files {
		names[file.Name] = true
	}
	complete := files[:0]
	for _, file := range files {
		if filepath.Ext(file.Name) == ".gz" && names[file.Name[:len(file.Name)-len(".gz")]] {
			continue
		}
		complete = append(complete, file)
	}
	return complete
}

// scanResult tells how much of the log was read
type scanResult struct {
	Truncated bool // Older entries were not read
	Skipped   int  // Lines that are not a request
}

// scan calls fn for every entry that matches the filter. name selects a file, "" reads all.
// Within a file the entries come in the order they were written.
func (l *Log) scan(name string, filter *Filter, fn func(*Entry)) (scanResult, error) {
	var result scanResult
	files, err := l.Files()
	if err != nil {
		return result, err
	}
	if name != "" {
		// Only names from the listing are opened, never a path from the request
		selected := []File{}
		for _, file := range files {
			if file.Name == name {
				selected = append(selected, file)
			}
		}
		if len(selected) == 0 {
			return result, ErrUnknownFile
		}
		files = selected
	}

	budget := l.MaxBytes
	if budget <= 0 {
		budget = defaultMaxBytes
	}
	base := int64(0)
	for _, file := range files {
		if !file.Closed.IsZero() && !filter.Start.IsZero() && file.Closed.Before(filter.Start.Truncate(time.Second)) {
			break // This file and all older ones end before the time that was asked for
		}
		if budget <= 0 {
			result.Truncated = true
			break
		}
		// Files are read from the newest to the oldest, so older entries get lower numbers
		base -= 1 << 40
		read, cut, err := l.scanFile(file, budget, base, filter, &result, fn)
		budget -= read
		result.Truncated = result.Truncated || cut
		if err != nil && !os.IsNotExist(err) {
			return result, err
		}
	}
	return result, nil
}

func (l *Log) scanFile(file File, budget int64, seq int64, filter *Filter, result *scanResult, fn func(*Entry)) (read int64, cut bool, err error) {
	f, err := os.Open(filepath.Join(l.Folder, file.Name))
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = f.Close() }()

	var source io.Reader = f
	skipPartial := false
	if filepath.Ext(file.Name) == ".gz" {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return 0, false, err
		}
		defer func() { _ = gz.Close() }()
		source = gz
	} else if info, err := f.Stat(); err != nil {
		return 0, false, err
	} else if info.Size() > budget {
		// Read the end of the file, that is where the newest entries are
		if _, err := f.Seek(info.Size()-budget, io.SeekStart); err != nil {
			return 0, false, err
		}
		cut, skipPartial = true, true
	}

	limited := &io.LimitedReader{R: source, N: budget}
	reader := bufio.NewReaderSize(limited, maxLineSize)
	for {
		data, readErr := reader.ReadSlice('\n')
		tooLong := false
		for errors.Is(readErr, bufio.ErrBufferFull) {
			tooLong = true
			_, readErr = reader.ReadSlice('\n')
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return budget - limited.N, cut, readErr
		}
		if readErr != nil {
			// A last line without line break is still being written, or cut by the limit
			break
		}
		if skipPartial {
			skipPartial = false
			continue
		}
		seq++
		var entry *Entry
		if !tooLong {
			entry = parseLine(data)
		}
		if entry == nil {
			result.Skipped++
			continue
		}
		if filter.match(entry) {
			entry.seq = seq
			fn(entry)
		}
	}
	if limited.N <= 0 && !cut {
		// A compressed file has more than the limit. Its newest entries are at the end
		// and were not read.
		cut = true
	}
	return budget - limited.N, cut, nil
}
