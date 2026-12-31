package auth

/*

	author: tobychui
*/

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/gorilla/sessions"
	db "imuslab.com/zoraxy/mod/database"
	"imuslab.com/zoraxy/mod/info/logger"
	"imuslab.com/zoraxy/mod/utils"
)

// Maximum number of characters allowed when changing a username
const maxUsernameLength = 64

type AuthAgent struct {
	// Session related
	SessionName             string
	SessionStore            *sessions.CookieStore
	Database                *db.Database
	LoginRedirectionHandler func(http.ResponseWriter, *http.Request)
	Logger                  *logger.Logger

	renameMutex sync.Mutex // Prevent concurrent renames from duplicating an account
}

type AuthEndpoints struct {
	Login         string
	Logout        string
	Register      string
	CheckLoggedIn string
	Autologin     string
}

// Constructor
func NewAuthenticationAgent(sessionName string, key []byte, sysdb *db.Database, allowReg bool, systemLogger *logger.Logger, loginRedirectionHandler func(http.ResponseWriter, *http.Request)) *AuthAgent {
	store := sessions.NewCookieStore(key)
	store.Options.HttpOnly = true
	store.Options.SameSite = http.SameSiteLaxMode
	err := sysdb.NewTable("auth")
	if err != nil {
		systemLogger.Println("Failed to create auth database. Terminating.")
		panic(err)
	}

	// Create a new AuthAgent object
	newAuthAgent := AuthAgent{
		SessionName:             sessionName,
		SessionStore:            store,
		Database:                sysdb,
		LoginRedirectionHandler: loginRedirectionHandler,
		Logger:                  systemLogger,
	}

	// Return the authAgent
	return &newAuthAgent
}

func GetSessionKey(sysdb *db.Database, logger *logger.Logger) (string, error) {
	if err := sysdb.NewTable("auth"); err != nil {
		logger.PrintAndLog("auth", "Failed to create auth table", err)
	}
	sessionKey := ""
	if !sysdb.KeyExists("auth", "sessionkey") {
		key := make([]byte, 32)
		rand.Read(key)
		sessionKey = string(key)
		if err := sysdb.Write("auth", "sessionkey", sessionKey); err != nil {
			logger.PrintAndLog("auth", "Failed to write authentication session key to database", err)
		}
		logger.PrintAndLog("auth", "New authentication session key generated", nil)
	} else {
		logger.PrintAndLog("auth", "Authentication session key loaded from database", nil)
		err := sysdb.Read("auth", "sessionkey", &sessionKey)
		if err != nil {
			return "", errors.New("database read error. Is the database file corrupted?")
		}
	}
	return sessionKey, nil
}

// This function will handle an http request and redirect to the given login address if not logged in
func (a *AuthAgent) HandleCheckAuth(w http.ResponseWriter, r *http.Request, handler func(http.ResponseWriter, *http.Request)) {
	if a.CheckAuth(r) {
		// User already logged in
		handler(w, r)
	} else {
		// User not logged in
		a.LoginRedirectionHandler(w, r)
	}
}

// Handle login request, require POST username and password
func (a *AuthAgent) HandleLogin(w http.ResponseWriter, r *http.Request) {
	// Get username from request using POST mode
	username, err := utils.PostPara(r, "username")
	if err != nil {
		// Username not defined
		a.Logger.PrintAndLog("auth", r.RemoteAddr+" trying to login with username: "+username, nil)
		utils.SendErrorResponse(w, "Username not defined or empty.")
		return
	}

	// Get password from request using POST mode
	password, err := utils.PostPara(r, "password")
	if err != nil {
		// Password not defined
		utils.SendErrorResponse(w, "Password not defined or empty.")
		return
	}

	// Get rememberme settings
	rememberme := false
	rmbme, _ := utils.PostPara(r, "rmbme")
	if rmbme == "true" {
		rememberme = true
	}

	// Check the database and see if this user is in the database
	passwordCorrect, rejectionReason := a.ValidateUsernameAndPasswordWithReason(username, password)
	// The database contain this user information. Check its password if it is correct
	if passwordCorrect {
		// Password correct
		// Set user as authenticated
		a.LoginUserByRequest(w, r, username, rememberme)

		// Print the login message to console
		a.Logger.PrintAndLog("auth", username+" logged in.", nil)
		utils.SendOK(w)
	} else {
		// Password incorrect
		a.Logger.PrintAndLog("auth", username+" login request rejected: "+rejectionReason, nil)

		utils.SendErrorResponse(w, rejectionReason)
		return
	}
}

func (a *AuthAgent) ValidateUsernameAndPassword(username string, password string) bool {
	succ, _ := a.ValidateUsernameAndPasswordWithReason(username, password)
	return succ
}

// validate the username and password, return reasons if the auth failed
func (a *AuthAgent) ValidateUsernameAndPasswordWithReason(username string, password string) (bool, string) {
	hashedPassword := Hash(password)
	var passwordInDB string
	err := a.Database.Read("auth", "passhash/"+username, &passwordInDB)
	if err != nil {
		// User not found or db exception
		a.Logger.PrintAndLog("auth", username+" login with incorrect password", nil)
		return false, "Invalid username or password"
	}

	if passwordInDB == hashedPassword {
		return true, ""
	} else {
		return false, "Invalid username or password"
	}
}

// Login the user by creating a valid session for this user
func (a *AuthAgent) LoginUserByRequest(w http.ResponseWriter, r *http.Request, username string, rememberme bool) {
	session, _ := a.SessionStore.Get(r, a.SessionName)

	session.Values["authenticated"] = true
	session.Values["username"] = username
	session.Values["rememberMe"] = rememberme

	// Check if remember me is clicked. If yes, set the maxage to 1 week.
	if rememberme {
		session.Options = newSessionOptions(r, 3600*24*7) // One week
	} else {
		session.Options = newSessionOptions(r, 3600*1) // One hour
	}
	if err := session.Save(r, w); err != nil {
		a.Logger.PrintAndLog("auth", "Failed to save login session", err)
	}
}

func newSessionOptions(r *http.Request, maxAge int) *sessions.Options {
	return &sessions.Options{
		MaxAge:   maxAge,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	}
}

// Handle logout, reply OK after logged out. WILL NOT DO REDIRECTION
func (a *AuthAgent) HandleLogout(w http.ResponseWriter, r *http.Request) {
	username, err := a.GetUserName(w, r)
	if err != nil {
		utils.SendErrorResponse(w, "user not logged in")
		return
	}
	if username != "" {
		a.Logger.PrintAndLog("auth", username+" logged out", nil)
	}
	// Revoke users authentication
	err = a.Logout(w, r)
	if err != nil {
		utils.SendErrorResponse(w, "Logout failed")
		return
	}

	utils.SendOK(w)
}

func (a *AuthAgent) Logout(w http.ResponseWriter, r *http.Request) error {
	session, err := a.SessionStore.Get(r, a.SessionName)
	if err != nil {
		return err
	}
	session.Values["authenticated"] = false
	session.Values["username"] = nil
	session.Options.MaxAge = -1
	return session.Save(r, w)
}

// Get the current session username from request
func (a *AuthAgent) GetUserName(w http.ResponseWriter, r *http.Request) (string, error) {
	if a.CheckAuth(r) {
		// This user has logged in.
		session, _ := a.SessionStore.Get(r, a.SessionName)
		return session.Values["username"].(string), nil
	} else {
		// This user has not logged in.
		return "", errors.New("user not logged in")
	}
}

// Get the current session user email from request
func (a *AuthAgent) GetUserEmail(w http.ResponseWriter, r *http.Request) (string, error) {
	if a.CheckAuth(r) {
		// This user has logged in.
		session, _ := a.SessionStore.Get(r, a.SessionName)
		username := session.Values["username"].(string)
		userEmail := ""
		err := a.Database.Read("auth", "email/"+username, &userEmail)
		if err != nil {
			return "", err
		}

		return userEmail, nil
	} else {
		// This user has not logged in.
		return "", errors.New("user not logged in")
	}
}

// Check if the user has logged in, return true / false in JSON
func (a *AuthAgent) CheckLogin(w http.ResponseWriter, r *http.Request) {
	if a.CheckAuth(r) {
		utils.SendJSONResponse(w, "true")
	} else {
		utils.SendJSONResponse(w, "false")
	}
}

// Handle new user register. Require POST username, password, group.
func (a *AuthAgent) HandleRegister(w http.ResponseWriter, r *http.Request, callback func(string, string)) {
	// Get username from request
	newusername, err := utils.PostPara(r, "username")
	if err != nil {
		utils.SendErrorResponse(w, "Missing 'username' paramter")
		return
	}

	// Get password from request
	password, err := utils.PostPara(r, "password")
	if err != nil {
		utils.SendErrorResponse(w, "Missing 'password' paramter")
		return
	}

	// Get email from request
	email, err := utils.PostPara(r, "email")
	if err != nil {
		utils.SendErrorResponse(w, "Missing 'email' paramter")
		return
	}

	_, err = mail.ParseAddress(email)
	if err != nil {
		utils.SendErrorResponse(w, "Invalid or malformed email")
		return
	}

	// Ok to proceed create this user
	err = a.CreateUserAccount(newusername, password, email)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Do callback if exists
	if callback != nil {
		callback(newusername, email)
	}

	// Return to the client with OK
	utils.SendOK(w)
	a.Logger.PrintAndLog("auth", "New user "+newusername+" added to system.", nil)
}

// Handle new user register without confirmation email. Require POST username, password, group.
func (a *AuthAgent) HandleRegisterWithoutEmail(w http.ResponseWriter, r *http.Request, callback func(string, string)) {
	// Get username from request
	newusername, err := utils.PostPara(r, "username")
	if err != nil {
		utils.SendErrorResponse(w, "Missing 'username' paramter")
		return
	}

	// Get password from request
	password, err := utils.PostPara(r, "password")
	if err != nil {
		utils.SendErrorResponse(w, "Missing 'password' paramter")
		return
	}

	// Ok to proceed create this user
	err = a.CreateUserAccount(newusername, password, "")
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Do callback if exists
	if callback != nil {
		callback(newusername, "")
	}

	// Return to the client with OK
	utils.SendOK(w)
	a.Logger.PrintAndLog("auth", "Admin account created: "+newusername, nil)
}

// Check authentication from request header's session value
func (a *AuthAgent) CheckAuth(r *http.Request) bool {
	session, err := a.SessionStore.Get(r, a.SessionName)
	if err != nil {
		return false
	}

	// Check if user is authenticated
	if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
		return false
	}
	return true
}

// Handle de-register of users. Require POST username.
// THIS FUNCTION WILL NOT CHECK FOR PERMISSION. PLEASE USE WITH PERMISSION HANDLER
func (a *AuthAgent) HandleUnregister(w http.ResponseWriter, r *http.Request) {
	// Check if the user is logged in
	if !a.CheckAuth(r) {
		// This user has not logged in
		utils.SendErrorResponse(w, "Login required to remove user from the system.")
		return
	}

	// Get username from request
	username, err := utils.PostPara(r, "username")
	if err != nil {
		utils.SendErrorResponse(w, "Missing 'username' paramter")
		return
	}

	err = a.UnregisterUser(username)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Return to the client with OK
	utils.SendOK(w)
	a.Logger.PrintAndLog("auth", "User "+username+" has been removed from the system", nil)
}

func (a *AuthAgent) UnregisterUser(username string) error {
	// Check if the user exists in the system database.
	if !a.Database.KeyExists("auth", "passhash/"+username) {
		// This user do not exists.
		return errors.New("this user does not exists")
	}

	// OK! Remove the user from the database
	if err := a.Database.Delete("auth", "passhash/"+username); err != nil {
		a.Logger.PrintAndLog("auth", "Failed to delete password hash for user "+username, err)
	}
	if err := a.Database.Delete("auth", "email/"+username); err != nil {
		a.Logger.PrintAndLog("auth", "Failed to delete email for user "+username, err)
	}
	return nil
}

// Handle username change of the current session user. Require POST newUsername and password.
func (a *AuthAgent) HandleChangeUsername(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "405 - Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	username, err := a.GetUserName(w, r)
	if err != nil {
		http.Error(w, "401 - Unauthorized", http.StatusUnauthorized)
		return
	}

	newUsername, err := utils.PostPara(r, "newUsername")
	if err != nil {
		utils.SendErrorResponse(w, "empty new username")
		return
	}

	password, err := utils.PostPara(r, "password")
	if err != nil {
		utils.SendErrorResponse(w, "empty current password")
		return
	}

	// The username is stored in the session cookie, so a session created before
	// the account was renamed elsewhere still carries the old name
	if !a.UserExists(username) {
		utils.SendErrorResponse(w, "This account has been renamed or removed. Please log in again")
		return
	}

	if !a.ValidateUsernameAndPassword(username, password) {
		utils.SendErrorResponse(w, "Invalid current password given")
		return
	}

	if err := a.RenameUser(username, newUsername); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	// Reissue the session under the new username so the user stays logged in
	session, _ := a.SessionStore.Get(r, a.SessionName)
	rememberme, _ := session.Values["rememberMe"].(bool)
	a.LoginUserByRequest(w, r, newUsername, rememberme)

	a.Logger.PrintAndLog("auth", "User "+username+" renamed to "+newUsername, nil)
	utils.SendOK(w)
}

// Check if the given string can be used as a new username
func validateNewUsername(username string) error {
	if username == "" {
		return errors.New("username cannot be empty")
	}
	if !utf8.ValidString(username) {
		return errors.New("username contains invalid characters")
	}
	if utf8.RuneCountInString(username) > maxUsernameLength {
		return errors.New("username is too long")
	}
	if strings.TrimSpace(username) != username {
		return errors.New("username cannot start or end with a space")
	}
	// Slash is the database key separator and colon is the separator used by
	// HTTP basic auth, which the WebDAV server logs users in with
	if strings.ContainsAny(username, `/\:`) {
		return errors.New("username cannot contain slashes or colons")
	}
	if strings.ContainsFunc(username, unicode.IsControl) {
		return errors.New("username contains invalid characters")
	}
	return nil
}

// Rename a user, keeping the password and email. This does not check for permission.
func (a *AuthAgent) RenameUser(username string, newUsername string) error {
	if err := validateNewUsername(newUsername); err != nil {
		return err
	}
	if username == newUsername {
		return errors.New("new username is the same as the current one")
	}

	a.renameMutex.Lock()
	defer a.renameMutex.Unlock()

	passwordHash := ""
	if err := a.Database.Read("auth", "passhash/"+username, &passwordHash); err != nil || passwordHash == "" {
		return errors.New("this user does not exists")
	}
	if a.UserExists(newUsername) {
		return errors.New("user with same name already exists")
	}

	// Write the new records before removing the old ones, so a database failure
	// cannot leave the system without an account
	if a.Database.KeyExists("auth", "email/"+username) {
		email := ""
		if err := a.Database.Read("auth", "email/"+username, &email); err != nil {
			return a.renameFailure(username, err)
		}
		if err := a.Database.Write("auth", "email/"+newUsername, email); err != nil {
			return a.renameFailure(username, err)
		}
	}
	if err := a.Database.Write("auth", "passhash/"+newUsername, passwordHash); err != nil {
		return a.renameFailure(username, err)
	}
	if err := a.Database.Delete("auth", "passhash/"+username); err != nil {
		// The old login is still valid, undo the rename
		if undoErr := a.Database.Delete("auth", "passhash/"+newUsername); undoErr != nil {
			a.Logger.PrintAndLog("auth", "Failed to undo rename of user "+username, undoErr)
		}
		return a.renameFailure(username, err)
	}
	if a.Database.KeyExists("auth", "email/"+username) {
		if err := a.Database.Delete("auth", "email/"+username); err != nil {
			a.Logger.PrintAndLog("auth", "Failed to delete email for user "+username, err)
		}
	}
	return nil
}

// Log a database error hit during a rename and return a message safe to show to the user
func (a *AuthAgent) renameFailure(username string, err error) error {
	a.Logger.PrintAndLog("auth", "Failed to rename user "+username, err)
	return errors.New("failed to update the account database")
}

// Get the number of users in the system
func (a *AuthAgent) GetUserCounts() int {
	entries, _ := a.Database.ListTable("auth")
	usercount := 0
	for _, keypairs := range entries {
		if strings.Contains(string(keypairs[0]), "passhash/") {
			// This is a user registry
			usercount++
		}
	}

	if usercount == 0 {
		a.Logger.PrintAndLog("auth", "There are no user in the database", nil)
	}
	return usercount
}

// List all username within the system
func (a *AuthAgent) ListUsers() []string {
	entries, _ := a.Database.ListTable("auth")
	results := []string{}
	for _, keypairs := range entries {
		if strings.Contains(string(keypairs[0]), "passhash/") {
			username := strings.Split(string(keypairs[0]), "/")[1]
			results = append(results, username)
		}
	}
	return results
}

// Check if the given username exists
func (a *AuthAgent) UserExists(username string) bool {
	userpasswordhash := ""
	err := a.Database.Read("auth", "passhash/"+username, &userpasswordhash)
	if err != nil || userpasswordhash == "" {
		return false
	}
	return true
}

// Update the session expire time given the request header.
func (a *AuthAgent) UpdateSessionExpireTime(w http.ResponseWriter, r *http.Request) bool {
	session, _ := a.SessionStore.Get(r, a.SessionName)
	if session.Values["authenticated"].(bool) {
		// User authenticated. Extend its expire time
		rememberme := session.Values["rememberMe"].(bool)
		// Extend the session expire time
		if rememberme {
			session.Options = newSessionOptions(r, 3600*24*7) // One week
		} else {
			session.Options = newSessionOptions(r, 3600*1) // One hour
		}
		if err := session.Save(r, w); err != nil {
			a.Logger.PrintAndLog("auth", "Failed to update session expire time", err)
		}
		return true
	} else {
		return false
	}
}

// Create user account
func (a *AuthAgent) CreateUserAccount(newusername string, password string, email string) error {
	// Check user already exists
	if a.UserExists(newusername) {
		return errors.New("user with same name already exists")
	}

	key := newusername
	hashedPassword := Hash(password)
	err := a.Database.Write("auth", "passhash/"+key, hashedPassword)
	if err != nil {
		return err
	}

	if email != "" {
		err = a.Database.Write("auth", "email/"+key, email)
		if err != nil {
			return err
		}
	}

	return nil
}

// Hash the given raw string into sha512 hash
func Hash(raw string) string {
	h := sha512.New()
	h.Write([]byte(raw))
	return hex.EncodeToString(h.Sum(nil))
}
