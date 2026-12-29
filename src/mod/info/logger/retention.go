package logger

/*
	Log Retention

	Rotation limits the size of the logs, this script limits their age.
	Entries are removed one by one based on their timestamp, so that a log
	file that covers a whole month can still follow a retention time in days
*/

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Rewritten log files are prepared under this name. It must not look like a
// log file, otherwise it would show up in the log viewer
const cleanupTempPattern = ".retention-*.tmp"

var errLogFileSwitched = errors.New("log file was switched during cleanup")

// CleanupResult is the amount of data removed by DeleteEntriesBefore
type CleanupResult struct {
	RemovedLines int64 // Lines removed from log files that are kept
	RemovedFiles int   // Log files that are removed completely
}

// SetClientIPAnonymization sets if HTTP requests are logged with the network
// of the client only. Entries that are already logged are not changed.
func (l *Logger) SetClientIPAnonymization(enabled bool) {
	l.anonymizeIP.Store(enabled)
}

// DeleteEntriesBefore permanently removes all entries logged before the given
// date from the current and the archived log files. A file that cannot be
// processed is reported in the error and does not stop the cleanup of the others.
func (l *Logger) DeleteEntriesBefore(ctx context.Context, date time.Time) (CleanupResult, error) {
	result := CleanupResult{}
	if l.LogFolder == "" {
		return result, nil
	}

	l.maintenanceMu.Lock()
	defer l.maintenanceMu.Unlock()

	// Remove what is left of a cleanup that was interrupted by a crash, it contains log entries
	leftovers, _ := filepath.Glob(filepath.Join(l.LogFolder, cleanupTempPattern))
	for _, leftover := range leftovers {
		_ = os.Remove(leftover)
	}

	// Handle a pending change of month first, so last month's file is not treated as the current one
	l.ValidateAndUpdateLogFilepath()
	l.fileMu.Lock()
	currentLogFile := l.CurrentLogFile
	l.fileMu.Unlock()

	logFiles, err := l.listLogFiles()
	if err != nil {
		return result, err
	}

	var errs []error
	for _, logFile := range logFiles {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}

		if currentLogFile != "" && filepath.Base(logFile) == filepath.Base(currentLogFile) {
			err = l.cleanupCurrentLog(ctx, logFile, date, &result)
		} else {
			err = cleanupArchivedLog(ctx, logFile, date, &result)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", filepath.Base(logFile), err))
		}
	}
	return result, errors.Join(errs...)
}

// listLogFiles returns the log files written by this logger. The log folder
// can be shared with other applications, so the filename has to match exactly.
func (l *Logger) listLogFiles() ([]string, error) {
	// e.g. zr_2026-7.log, zr_2026-7.20260701-010101.log.gz or zr_2026-7.log.20260701-010101.log.gz
	filenameFormat := regexp.MustCompile(`^` + regexp.QuoteMeta(l.Prefix) + `_\d{4}-\d{1,2}(\.log)?(\.\d{8}-\d{6})?\.log(\.gz)?$`)

	entries, err := os.ReadDir(l.LogFolder)
	if err != nil {
		return nil, err
	}
	logFiles := []string{}
	for _, entry := range entries {
		if entry.Type().IsRegular() && filenameFormat.MatchString(entry.Name()) {
			logFiles = append(logFiles, filepath.Join(l.LogFolder, entry.Name()))
		}
	}
	return logFiles, nil
}

// cleanupArchivedLog removes expired entries from a log file that is no longer written to
func cleanupArchivedLog(ctx context.Context, path string, date time.Time, result *CleanupResult) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}

	removeFile := func() error {
		if err := os.Remove(path); err != nil {
			return err
		}
		result.RemovedFiles++
		return nil
	}

	if info.ModTime().Before(date) {
		// Nothing was written since, so all entries are expired
		return removeFile()
	}

	src, closeSrc, err := openLogFile(path)
	if err != nil {
		return err
	}
	expired, err := hasExpiredEntry(ctx, src, date)
	closeSrc()
	if err != nil || !expired {
		return err
	}

	src, closeSrc, err = openLogFile(path)
	if err != nil {
		return err
	}
	defer closeSrc()

	tmp, err := os.CreateTemp(filepath.Dir(path), cleanupTempPattern)
	if err != nil {
		return err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()

	var dst io.Writer = tmp
	var compressor *gzip.Writer
	if strings.HasSuffix(path, ".gz") {
		compressor = gzip.NewWriter(tmp)
		dst = compressor
	}

	filter := newEntryFilter(date, dst)
	if err := filter.copyLines(ctx, src); err != nil {
		return err
	}
	if err := filter.flush(); err != nil {
		return err
	}
	if compressor != nil {
		if err := compressor.Close(); err != nil {
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	closeSrc() // Windows cannot replace a file that is still open

	if filter.kept == 0 {
		return removeFile()
	}

	// Keep the modification time, both rotation and cleanup use it as the age of the file
	if err := os.Chmod(tmp.Name(), info.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Chtimes(tmp.Name(), info.ModTime(), info.ModTime()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	result.RemovedLines += filter.removed
	return nil
}

// cleanupCurrentLog removes expired entries from the log file that is being
// written to. Logging is only paused while the last few entries are copied.
func (l *Logger) cleanupCurrentLog(ctx context.Context, path string, date time.Time, result *CleanupResult) error {
	src, closeSrc, err := openLogFile(path)
	if err != nil {
		return err
	}
	expired, err := hasExpiredEntry(ctx, src, date)
	closeSrc()
	if err != nil || !expired {
		return err
	}

	src, closeSrc, err = openLogFile(path)
	if err != nil {
		return err
	}
	defer closeSrc()
	info, err := os.Stat(path)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), cleanupTempPattern)
	if err != nil {
		return err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()

	filter := newEntryFilter(date, tmp)
	if err := filter.copyLines(ctx, src); err != nil {
		return err
	}

	// Pause logging, then copy what was logged in the meantime and swap the files
	l.fileMu.Lock()
	defer l.fileMu.Unlock()
	if l.file == nil || l.logger == nil || l.CurrentLogFile != path {
		return errLogFileSwitched
	}
	if err := filter.copyLines(ctx, src); err != nil {
		return err
	}
	if err := filter.flush(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), info.Mode().Perm()); err != nil {
		return err
	}
	closeSrc() // Windows cannot replace a file that is still open
	_ = l.file.Close()
	renameErr := os.Rename(tmp.Name(), path)

	// Continue logging in any case, this opens the original file if it was not replaced
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o755)
	if err != nil {
		l.file = nil
		l.logger = nil
		return errors.Join(renameErr, fmt.Errorf("unable to reopen log file, logging is disabled: %w", err))
	}
	l.file = file
	l.logger.SetOutput(file)
	if renameErr != nil {
		return renameErr
	}
	result.RemovedLines += filter.removed
	return nil
}

// openLogFile opens a plain or compressed log file. The returned close
// function can be called more than once.
func openLogFile(path string) (*bufio.Reader, func(), error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	if !strings.HasSuffix(path, ".gz") {
		return bufio.NewReader(file), func() { _ = file.Close() }, nil
	}

	if gzipReader, err := gzip.NewReader(file); err == nil {
		return bufio.NewReader(gzipReader), func() { _ = file.Close() }, nil
	}
	_ = file.Close()

	// Older versions wrote zip files with the .gz extension
	zipReader, err := zip.OpenReader(path)
	if err != nil {
		return nil, nil, err
	}
	if len(zipReader.File) == 0 {
		_ = zipReader.Close()
		return nil, nil, errors.New("zip file is empty")
	}
	content, err := zipReader.File[0].Open()
	if err != nil {
		_ = zipReader.Close()
		return nil, nil, err
	}
	return bufio.NewReader(content), func() { _ = zipReader.Close() }, nil
}

// entryDate returns the date (YYYY-MM-DD) of a log line, or false if the line has no timestamp
func entryDate(line []byte) (string, bool) {
	// Lines start with either "[2006-01-02 15:04:05.000000]" or "2006/01/02 15:04:05 [2006-01-02 ..."
	line = bytes.TrimPrefix(line, []byte("["))
	if len(line) < len(time.DateOnly) {
		return "", false
	}
	date := strings.ReplaceAll(string(line[:len(time.DateOnly)]), "/", "-")
	if _, err := time.Parse(time.DateOnly, date); err != nil {
		return "", false
	}
	return date, true
}

// hasExpiredEntry checks if there is any entry logged before the given date.
// The oldest entries come first, so this usually returns after a few lines.
func hasExpiredEntry(ctx context.Context, src *bufio.Reader, date time.Time) (bool, error) {
	firstKeptDate := date.Format(time.DateOnly)
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		line, err := src.ReadBytes('\n')
		if lineDate, ok := entryDate(line); ok && lineDate < firstKeptDate {
			return true, nil
		}
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
}

// entryFilter copies the log lines that are not expired
type entryFilter struct {
	firstKeptDate string
	dst           *bufio.Writer
	unterminated  []byte // Last line read without a line break, it might not be completely written yet
	expired       bool   // If the current entry is expired, lines without timestamp belong to the entry above
	kept          int64
	removed       int64
}

func newEntryFilter(date time.Time, dst io.Writer) *entryFilter {
	return &entryFilter{
		firstKeptDate: date.Format(time.DateOnly),
		dst:           bufio.NewWriter(dst),
		expired:       true, // Lines above the first timestamp are the oldest of the file
	}
}

// copyLines copies all complete lines, call it again to continue after more lines were added to the file
func (f *entryFilter) copyLines(ctx context.Context, src *bufio.Reader) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := src.ReadBytes('\n')
		if len(f.unterminated) > 0 {
			line = append(f.unterminated, line...)
			f.unterminated = nil
		}
		if err == io.EOF {
			f.unterminated = line
			return nil
		}
		if err != nil {
			return err
		}
		if err := f.copyLine(line); err != nil {
			return err
		}
	}
}

func (f *entryFilter) copyLine(line []byte) error {
	if lineDate, ok := entryDate(line); ok {
		f.expired = lineDate < f.firstKeptDate
	}
	if f.expired {
		f.removed++
		return nil
	}
	f.kept++
	_, err := f.dst.Write(line)
	return err
}

// flush writes everything that is still buffered, call this after the last copyLines
func (f *entryFilter) flush() error {
	if len(f.unterminated) > 0 {
		if err := f.copyLine(f.unterminated); err != nil {
			return err
		}
		f.unterminated = nil
	}
	return f.dst.Flush()
}
