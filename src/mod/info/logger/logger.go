package logger

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

/*
	Zoraxy Logger

	This script is designed to make a managed log for the Zoraxy
	and replace the ton of log.Println in the system core.
	The core logger is based in golang's build-in log package
*/

type Logger struct {
	Prefix         string        // Prefix for log files
	LogFolder      string        // Folder to store the log  file
	CurrentLogFile string        // Current writing filename
	RotateOption   *RotateOption // Options for log rotation, see rotate.go

	// Internal
	logRotateTicker *time.Ticker
	logger          *log.Logger
	file            *os.File
	fileMu          sync.Mutex  // Guards CurrentLogFile, logger and file
	maintenanceMu   sync.Mutex  // Serializes log rotation and retention cleanup, lock this before fileMu
	anonymizeIP     atomic.Bool // Log the network instead of the full client IP, see SetClientIPAnonymization
}

// Create a new logger that log to files
func NewLogger(logFilePrefix string, logFolder string) (*Logger, error) {
	err := os.MkdirAll(logFolder, 0o775)
	if err != nil {
		return nil, err
	}

	thisLogger := Logger{
		Prefix:    logFilePrefix,
		LogFolder: logFolder,
	}

	// Create the log file if not exists
	logFilePath := thisLogger.getLogFilepath()
	f, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o755)
	if err != nil {
		return nil, err
	}
	thisLogger.CurrentLogFile = logFilePath
	thisLogger.file = f

	// Initiate the log rotation ticker
	thisLogger.logRotateTicker = time.NewTicker(1 * time.Hour)
	go func() {
		for range thisLogger.logRotateTicker.C {
			err := thisLogger.RotateLog()
			if err != nil {
				log.Println("Log rotation error: ", err.Error())
			}
		}
	}()

	// Start the logger
	logger := log.New(f, "", log.Flags()&^(log.Ldate|log.Ltime))
	logger.SetFlags(0)
	logger.SetOutput(f)
	thisLogger.logger = logger
	return &thisLogger, nil
}

// Create a fmt logger that only log to STDOUT
func NewFmtLogger() (*Logger, error) {
	return &Logger{
		Prefix:         "",
		LogFolder:      "",
		CurrentLogFile: "",
		logger:         nil,
		file:           nil,
	}, nil
}

// SetRotateOption will set the log rotation option
func (l *Logger) SetRotateOption(option *RotateOption) {
	l.RotateOption = option
}

func (l *Logger) getLogFilepath() string {
	year, month, _ := time.Now().Date()
	return filepath.Join(l.LogFolder, l.Prefix+"_"+strconv.Itoa(year)+"-"+strconv.Itoa(int(month))+".log")
}

// PrintAndLog will log the message to file and print the log to STDOUT
func (l *Logger) PrintAndLog(title string, message string, originalError error) {
	go func() {
		l.Log(title, message, originalError, true)
	}()
}

// Println is a fast snap-in replacement for log.Println
func (l *Logger) Println(v ...any) {
	// Convert the array of interfaces into string
	message := fmt.Sprint(v...)
	go func() {
		l.Log("internal", string(message), nil, true)
	}()
}

func (l *Logger) Log(title string, errorMessage string, originalError error, copyToSTDOUT bool) {
	logLine := "[" + time.Now().Format("2006-01-02 15:04:05.000000") + "] [" + toSingleLine(title) + "] "
	if originalError == nil {
		logLine += "[system:info] " + toSingleLine(errorMessage)
	} else {
		logLine += "[system:error] " + toSingleLine(errorMessage) + ": " + toSingleLine(originalError.Error())
	}

	loggedToFile := l.writeLine(logLine)
	if !loggedToFile || copyToSTDOUT {
		// Use STDOUT instead of logger
		fmt.Println(logLine)
	}
}

// writeLine appends a line to the current log file, returns false if logging to file is disabled
func (l *Logger) writeLine(line string) bool {
	l.fileMu.Lock()
	defer l.fileMu.Unlock()
	l.validateAndUpdateLogFilepath()
	if l.logger == nil || l.file == nil {
		return false
	}
	l.logger.Println(line)
	return true
}

var lineBreakReplacer = strings.NewReplacer("\r", "\\r", "\n", "\\n")

func toSingleLine(s string) string {
	if !strings.ContainsAny(s, "\r\n") {
		return s
	}
	return lineBreakReplacer.Replace(s)
}

// Validate if the logging target is still valid (detect any months change)
func (l *Logger) ValidateAndUpdateLogFilepath() {
	l.fileMu.Lock()
	defer l.fileMu.Unlock()
	l.validateAndUpdateLogFilepath()
}

// validateAndUpdateLogFilepath must be called with fileMu held
func (l *Logger) validateAndUpdateLogFilepath() {
	if l.file == nil {
		return
	}
	expectedCurrentLogFilepath := l.getLogFilepath()
	if l.CurrentLogFile != expectedCurrentLogFilepath {
		// Change of month. Update to a new log file
		_ = l.file.Close()
		l.file = nil

		// Archive the old log file
		err := l.ArchiveLog(l.CurrentLogFile)
		if err != nil {
			log.Println("Unable to archive old log file: ", err.Error())
		}

		// Create a new log file
		f, err := os.OpenFile(expectedCurrentLogFilepath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o755)
		if err != nil {
			log.Println("Unable to create new log. Logging is disabled: ", err.Error())
			l.logger = nil
			return
		}
		l.CurrentLogFile = expectedCurrentLogFilepath
		l.file = f

		// Start a new logger
		logger := log.New(f, "", log.Default().Flags())
		l.logger = logger
	}
}

func (l *Logger) Close() {
	l.fileMu.Lock()
	defer l.fileMu.Unlock()
	if l.file != nil {
		if err := l.file.Close(); err != nil {
			log.Println("Error closing log file:", err)
		}
	}
	l.StopLogRotateTicker()
}
