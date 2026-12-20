package utils

import (
	"errors"
	"html"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

/*
	Common

	Some commonly used functions in ArozOS

*/

// FoldHeaderName returns a header name in lowercase with every character other than
// letters and digits as '-'. CGI style backends read Remote-User, Remote_User and
// (PHP) Remote.User as the same variable, so compare names in this form.
func FoldHeaderName(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		default:
			return '-'
		}
	}, strings.TrimSpace(name))
}

// HeaderNameIn reports whether name is any spelling of one of the names
func HeaderNameIn(name string, names []string) bool {
	folded := FoldHeaderName(name)
	return slices.ContainsFunc(names, func(n string) bool {
		return FoldHeaderName(n) == folded
	})
}

// RemoveHeaders deletes every spelling of the named headers from h. The names are also
// taken out of the Connection header, so values set afterwards reach the upstream.
func RemoveHeaders(h http.Header, names []string) {
	maps.DeleteFunc(h, func(key string, _ []string) bool {
		return HeaderNameIn(key, names)
	})
	ProtectFromHopByHop(h, names)
}

// ProtectFromHopByHop takes the names out of the Connection header. A client could
// otherwise list a header set by Zoraxy there and have it removed as hop-by-hop.
func ProtectFromHopByHop(h http.Header, names []string) {
	var kept []string
	changed := false
	for _, value := range h.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if token = strings.TrimSpace(token); token == "" {
				continue
			}
			if HeaderNameIn(token, names) {
				changed = true
				continue
			}
			kept = append(kept, token)
		}
	}
	if !changed {
		return
	}
	h.Del("Connection")
	if len(kept) > 0 {
		h.Set("Connection", strings.Join(kept, ", "))
	}
}

// Response related
func SendTextResponse(w http.ResponseWriter, msg string) {
	_, _ = w.Write([]byte(msg))
}

// Send JSON response, with an extra json header
func SendJSONResponse(w http.ResponseWriter, json string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(json))
}

func SendErrorResponse(w http.ResponseWriter, errMsg string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("{\"error\":\"" + errMsg + "\"}"))
}

func SendOK(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("\"OK\""))
}

// Get GET parameter
func GetPara(r *http.Request, key string) (string, error) {
	// Get first value from the URL query
	value := r.URL.Query().Get(key)
	if len(value) == 0 {
		return "", errors.New("invalid " + key + " given")
	}
	return value, nil
}

// Get GET parameter as boolean, only accept "true" or "false" (case insensitive)
func GetBool(r *http.Request, key string) (bool, error) {
	x, err := GetPara(r, key)
	if err != nil {
		return false, err
	}

	// Convert to lowercase and trim spaces just once to compare
	switch strings.ToLower(strings.TrimSpace(x)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}

	return false, errors.New("invalid boolean given")
}

// Get POST parameter
func PostPara(r *http.Request, key string) (string, error) {
	// Try to parse the form
	if err := r.ParseForm(); err != nil {
		return "", err
	}
	// Get first value from the form
	x := r.Form.Get(key)
	if len(x) == 0 {
		return "", errors.New("invalid " + key + " given")
	}
	return x, nil
}

// Get POST parameter as time.Duration
func PostDuration(r *http.Request, key string) (*time.Duration, error) {
	// Try to parse the form
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	// Get first value from the form
	x := r.Form.Get(key)
	if len(x) == 0 {
		return nil, errors.New("invalid " + key + " given")
	}

	duration, err := time.ParseDuration(x)
	if err != nil {
		return nil, errors.Join(errors.New("invalid "+key+" duration"), err)
	}
	return &duration, nil
}

// Get POST parameter as boolean, only accept "true" or "false" (case insensitive)
func PostBool(r *http.Request, key string) (bool, error) {
	x, err := PostPara(r, key)
	if err != nil {
		return false, err
	}

	// Convert to lowercase and trim spaces just once to compare
	switch strings.ToLower(strings.TrimSpace(x)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}

	return false, errors.New("invalid boolean given")
}

// Get POST paramter as int
func PostInt(r *http.Request, key string) (int, error) {
	x, err := PostPara(r, key)
	if err != nil {
		return 0, err
	}

	x = strings.TrimSpace(x)
	rx, err := strconv.Atoi(x)
	if err != nil {
		return 0, err
	}

	return rx, nil
}

func FileExists(filename string) bool {
	_, err := os.Stat(filename)
	if err == nil {
		// File exists
		return true
	} else if errors.Is(err, os.ErrNotExist) {
		// File does not exist
		return false
	}
	// Some other error
	return false
}

func IsDir(path string) bool {
	if !FileExists(path) {
		return false
	}
	fi, err := os.Stat(path)
	if err != nil {
		log.Fatal(err)
		return false
	}
	switch mode := fi.Mode(); {
	case mode.IsDir():
		return true
	case mode.IsRegular():
		return false
	}
	return false
}

func TimeToString(targetTime time.Time) string {
	return targetTime.Format("2006-01-02 15:04:05")
}

// Check if given string in a given slice
func StringInArray(arr []string, str string) bool {
	for _, a := range arr {
		if a == str {
			return true
		}
	}
	return false
}

func StringInArrayIgnoreCase(arr []string, str string) bool {
	smallArray := []string{}
	for _, item := range arr {
		smallArray = append(smallArray, strings.ToLower(item))
	}

	return StringInArray(smallArray, strings.ToLower(str))
}

// Validate if the listening address is correct
func ValidateListeningAddress(address string) bool {
	// Check if the address starts with a colon, indicating it's just a port
	if strings.HasPrefix(address, ":") {
		return true
	}

	// Split the address into host and port parts
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		// Try to parse it as just a port
		if _, err := strconv.Atoi(address); err == nil {
			return false // It's just a port number
		}
		return false // It's an invalid address
	}

	// Check if the port part is a valid number
	if _, err := strconv.Atoi(port); err != nil {
		return false
	}

	// Check if the host part is a valid IP address or empty (indicating any IP)
	if host != "" {
		if net.ParseIP(host) == nil {
			return false
		}
	}

	return true
}

// SanitizeLogContent escapes special HTML characters in log content to prevent XSS attacks.
// See #1028
func SanitizeLogContent(content string) string {
	return html.EscapeString(content)
}
