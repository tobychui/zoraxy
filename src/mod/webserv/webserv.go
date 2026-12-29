package webserv

import (
	"embed"
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"imuslab.com/zoraxy/mod/auth"
	"imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/utils"
)

/*
	Static Web Server package

	This module host a static web server
*/

//go:embed templates/*
var templates embed.FS

/*
WebServerOptions define the default option for the webserv
might get override by user settings loaded from db

Any changes in here might need to also update the StaticWebServerStatus struct
in handler.go. See handler.go for more information.
*/
type WebServerOptions struct {
	Port                        string             // Port for listening
	EnableDirectoryListing      bool               // Enable listing of directory
	WebRoot                     string             // Folder for stroing the static web folders
	DisableListenToAllInterface bool               // Disable listening to all interfaces, only listen to localhost
	EnableWebDAV                bool               // Enable WebDAV server
	WebDAVPort                  string             // Port for WebDAV server (default: 5488)
	UseCustomCredentials        bool               // Use custom credentials for WebDAV instead of the global credentials in auth module
	Logger                      *logger.Logger     // System logger
	Sysdb                       *database.Database // Database for storing configs
	AuthAgent                   *auth.AuthAgent    // Authentication agent for WebDAV basic auth
}

type WebServer struct {
	WebDAV *WebDAVServer

	mux       *http.ServeMux
	server    *http.Server
	option    *WebServerOptions
	isRunning bool
	mu        sync.Mutex
}

// NewWebServer creates a new WebServer instance. One instance only
func NewWebServer(options *WebServerOptions) *WebServer {
	if options.Logger == nil {
		options.Logger, _ = logger.NewFmtLogger()
	}
	if !utils.FileExists(options.WebRoot) {
		// Web root folder not exists. Create one with default templates
		if err := os.MkdirAll(filepath.Join(options.WebRoot, "html"), 0o775); err != nil {
			options.Logger.PrintAndLog("static-webserv", "Failed to create web root html folder", err)
		}
		if err := os.MkdirAll(filepath.Join(options.WebRoot, "templates"), 0o775); err != nil {
			options.Logger.PrintAndLog("static-webserv", "Failed to create web root templates folder", err)
		}
		indexTemplate, err := templates.ReadFile("templates/index.html")
		if err != nil {
			options.Logger.PrintAndLog("static-webserv", "Failed to read static wev server template file: ", err)
		} else {
			if err := os.WriteFile(filepath.Join(options.WebRoot, "html", "index.html"), indexTemplate, 0o775); err != nil {
				options.Logger.PrintAndLog("static-webserv", "Failed to write static web server index file", err)
			}
		}

	}

	// Create a new WebDAV server if AuthAgent is provided
	var newWebDAV *WebDAVServer
	if options.AuthAgent != nil {
		newWebDAV = NewWebDAVServer(options, options.AuthAgent)
	}

	// Create new table to store the config
	if err := options.Sysdb.NewTable("webserv"); err != nil {
		options.Logger.PrintAndLog("static-webserv", "Failed to create webserv database table", err)
	}
	return &WebServer{
		mux:       http.NewServeMux(),
		WebDAV:    newWebDAV,
		option:    options,
		isRunning: false,
		mu:        sync.Mutex{},
	}
}

// Restore the configuration to previous config
func (ws *WebServer) RestorePreviousState() {
	// Set the port
	port := ws.option.Port
	if err := ws.option.Sysdb.Read("webserv", "port", &port); err != nil {
		ws.option.Logger.PrintAndLog("static-webserv", "Failed to read web server port", err)
	}
	ws.option.Port = port

	// Set the enable directory list
	enableDirList := ws.option.EnableDirectoryListing
	if err := ws.option.Sysdb.Read("webserv", "dirlist", &enableDirList); err != nil {
		ws.option.Logger.PrintAndLog("static-webserv", "Failed to read directory listing setting", err)
	}
	ws.option.EnableDirectoryListing = enableDirList

	// Set disable listen to all interface
	disableListenToAll := ws.option.DisableListenToAllInterface
	if err := ws.option.Sysdb.Read("webserv", "disableListenToAllInterface", &disableListenToAll); err != nil {
		ws.option.Logger.PrintAndLog("static-webserv", "Failed to read disable listen to all interface setting", err)
	}
	ws.option.DisableListenToAllInterface = disableListenToAll

	// Set WebDAV enable state
	enableWebDAV := ws.option.EnableWebDAV
	if err := ws.option.Sysdb.Read("webserv", "enableWebDAV", &enableWebDAV); err != nil {
		ws.option.Logger.PrintAndLog("static-webserv", "Failed to read WebDAV enable setting", err)
	}
	ws.option.EnableWebDAV = enableWebDAV

	// Set WebDAV port
	webdavPort := "5488"
	if ws.option.WebDAVPort != "" {
		webdavPort = ws.option.WebDAVPort
	}
	if err := ws.option.Sysdb.Read("webserv", "webdavPort", &webdavPort); err != nil {
		ws.option.Logger.PrintAndLog("static-webserv", "Failed to read WebDAV port", err)
	}
	ws.option.WebDAVPort = webdavPort

	// Set UseCustomCredentials
	useCustomCredentials := ws.option.UseCustomCredentials
	if err := ws.option.Sysdb.Read("webserv", "useCustomCredentials", &useCustomCredentials); err != nil {
		ws.option.Logger.PrintAndLog("static-webserv", "Failed to read custom credentials setting", err)
	}
	ws.option.UseCustomCredentials = useCustomCredentials

	// Check the running state
	webservRunning := true
	if err := ws.option.Sysdb.Read("webserv", "enabled", &webservRunning); err != nil {
		ws.option.Logger.PrintAndLog("static-webserv", "Failed to read enabled state", err)
	}
	if webservRunning {
		if err := ws.Start(); err != nil {
			ws.option.Logger.PrintAndLog("static-webserv", "Failed to start web server", err)
		}
	} else {
		if err := ws.Stop(); err != nil {
			ws.option.Logger.PrintAndLog("static-webserv", "Failed to stop web server", err)
		}
	}

	// Start WebDAV if enabled
	if enableWebDAV && ws.WebDAV != nil {
		if err := ws.WebDAV.Start(webdavPort); err != nil {
			ws.option.Logger.PrintAndLog("webdav", "Failed to start WebDAV server", err)
		}
	}
}

// ChangePort changes the server's port.
func (ws *WebServer) ChangePort(port string) error {
	if isPortInUse(port) {
		return errors.New("selected port is used by another process")
	}

	if ws.isRunning {
		if err := ws.Stop(); err != nil {
			return err
		}
	}

	ws.option.Port = port
	ws.server.Addr = ":" + port

	err := ws.Start()
	if err != nil {
		return err
	}

	ws.option.Logger.PrintAndLog("static-webserv", "Listening port updated to "+port, nil)
	if err := ws.option.Sysdb.Write("webserv", "port", port); err != nil {
		ws.option.Logger.PrintAndLog("static-webserv", "Failed to save web server port", err)
	}

	return nil
}

// Get current using port in options
func (ws *WebServer) GetListeningPort() string {
	return ws.option.Port
}

// Start starts the web server.
func (ws *WebServer) Start() error {
	ws.mu.Lock()
	defer ws.mu.Unlock()

	// Check if server already running
	if ws.isRunning {
		return fmt.Errorf("web server is already running")
	}

	// Check if the port is usable
	if isPortInUse(ws.option.Port) {
		return errors.New("port already in use or access denied by host OS")
	}

	// Dispose the old mux and create a new one
	ws.mux = http.NewServeMux()

	// Create a static web server
	fs := http.FileServer(http.Dir(filepath.Join(ws.option.WebRoot, "html")))
	ws.mux.Handle("/", ws.fsMiddleware(fs))

	listenAddr := ":" + ws.option.Port
	if ws.option.DisableListenToAllInterface {
		listenAddr = "127.0.0.1:" + ws.option.Port
	}
	ws.server = &http.Server{
		Addr:    listenAddr,
		Handler: ws.mux,
	}

	go func() {
		if err := ws.server.ListenAndServe(); err != nil {
			if err != http.ErrServerClosed {
				ws.option.Logger.PrintAndLog("static-webserv", "Web server failed to start", err)
			}
		}
	}()

	ws.option.Logger.PrintAndLog("static-webserv", "Static Web Server started. Listeing on :"+ws.option.Port, nil)
	ws.isRunning = true
	if err := ws.option.Sysdb.Write("webserv", "enabled", true); err != nil {
		ws.option.Logger.PrintAndLog("static-webserv", "Failed to save web server enabled state", err)
	}
	return nil
}

// Stop stops the web server.
func (ws *WebServer) Stop() error {
	ws.mu.Lock()
	defer ws.mu.Unlock()

	if !ws.isRunning {
		return fmt.Errorf("web server is not running")
	}

	if err := ws.server.Close(); err != nil {
		return err
	}
	ws.option.Logger.PrintAndLog("static-webserv", "Static Web Server stopped", nil)
	ws.isRunning = false
	if err := ws.option.Sysdb.Write("webserv", "enabled", false); err != nil {
		ws.option.Logger.PrintAndLog("static-webserv", "Failed to save web server enabled state", err)
	}
	return nil
}

func (ws *WebServer) Restart() error {
	if ws.isRunning {
		if err := ws.Stop(); err != nil {
			return err
		}
	}

	if err := ws.Start(); err != nil {
		return err
	}

	ws.option.Logger.PrintAndLog("static-webserv", "Static Web Server restarted. Listening on :"+ws.option.Port, nil)
	return nil
}

func (ws *WebServer) IsRunning() bool {
	ws.mu.Lock()
	defer ws.mu.Unlock()
	return ws.isRunning
}

// UpdateDirectoryListing enables or disables directory listing.
func (ws *WebServer) UpdateDirectoryListing(enable bool) {
	ws.option.EnableDirectoryListing = enable
	if err := ws.option.Sysdb.Write("webserv", "dirlist", enable); err != nil {
		ws.option.Logger.PrintAndLog("static-webserv", "Failed to save directory listing setting", err)
	}
}

// StartWebDAV starts the WebDAV server
func (ws *WebServer) StartWebDAV() error {
	if ws.WebDAV == nil {
		return fmt.Errorf("WebDAV server is not initialized")
	}
	err := ws.WebDAV.Start(ws.option.WebDAVPort)
	if err != nil {
		return err
	}
	ws.option.EnableWebDAV = true
	if err := ws.option.Sysdb.Write("webserv", "enableWebDAV", true); err != nil {
		ws.option.Logger.PrintAndLog("webdav", "Failed to save WebDAV enable setting", err)
	}
	return nil
}

// StopWebDAV stops the WebDAV server
func (ws *WebServer) StopWebDAV() error {
	if ws.WebDAV == nil {
		return fmt.Errorf("WebDAV server is not initialized")
	}
	err := ws.WebDAV.Stop()
	if err != nil {
		return err
	}
	ws.option.EnableWebDAV = false
	if err := ws.option.Sysdb.Write("webserv", "enableWebDAV", false); err != nil {
		ws.option.Logger.PrintAndLog("webdav", "Failed to save WebDAV enable setting", err)
	}
	return nil
}

// ChangeWebDAVPort changes the WebDAV server's port
func (ws *WebServer) ChangeWebDAVPort(port string) error {
	if ws.WebDAV == nil {
		return fmt.Errorf("WebDAV server is not initialized")
	}

	if isPortInUse(port) {
		return errors.New("selected port is used by another process")
	}

	if ws.WebDAV.IsRunning() {
		if err := ws.WebDAV.Restart(port); err != nil {
			return err
		}
	}

	ws.option.WebDAVPort = port
	if err := ws.option.Sysdb.Write("webserv", "webdavPort", port); err != nil {
		ws.option.Logger.PrintAndLog("webdav", "Failed to save WebDAV port", err)
	}
	ws.option.Logger.PrintAndLog("webdav", "WebDAV port updated to "+port, nil)

	return nil
}

// Close stops the web server without returning an error.
func (ws *WebServer) Close() {
	if err := ws.Stop(); err != nil {
		ws.option.Logger.PrintAndLog("static-webserv", "Failed to stop web server", err)
	}
	if ws.WebDAV != nil {
		ws.WebDAV.Close()
	}
}

// SetCustomCredentials sets custom username and password for WebDAV
func (ws *WebServer) SetCustomCredentials(username, password string) error {
	// Hash the password
	hashedPassword := auth.Hash(password)

	// Save username and hashed password to database
	err := ws.option.Sysdb.Write("webserv", "webdavCustomUsername", username)
	if err != nil {
		return err
	}

	err = ws.option.Sysdb.Write("webserv", "webdavCustomPasswordHash", hashedPassword)
	if err != nil {
		return err
	}

	ws.option.Logger.PrintAndLog("webdav", "Custom credentials updated for user: "+username, nil)
	return nil
}
