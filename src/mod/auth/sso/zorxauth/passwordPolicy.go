package zorxauth

/*
	passwordPolicy.go

	Password login policy for accounts with passkeys, and the administrator tools
	to recover an account that lost them.

	The policy only ever restricts accounts with at least one registered passkey,
	so an account without one can always sign in with its password. Removing the
	passkeys of a user is therefore enough to give them password login back.
*/

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"imuslab.com/zoraxy/mod/utils"
)

const (
	// PasswordPolicyInherit makes a user follow the global policy. Not valid as the global policy.
	PasswordPolicyInherit = ""
	// PasswordPolicyAllow keeps password login available next to passkeys
	PasswordPolicyAllow = "allow"
	// PasswordPolicyRequireTOTP accepts the password only if the account has 2FA enabled
	PasswordPolicyRequireTOTP = "totp"
	// PasswordPolicyPasskeyOnly disables password login
	PasswordPolicyPasskeyOnly = "passkey_only"
)

// loginFailedMessage answers every failed password login. It must stay the same for
// a wrong password and for a login blocked by policy. Otherwise the login form would
// confirm guessed passwords, or reveal which accounts exist and have a passkey.
const loginFailedMessage = "Invalid username or password. If your account has a passkey, sign in with the passkey instead."

// passkeyInfo describes a registered passkey without its key material
type passkeyInfo struct {
	ID         string   `json:"id"` // base64url encoded
	Name       string   `json:"name"`
	CreatedAt  int64    `json:"createdAt"`
	LastUsedAt int64    `json:"lastUsedAt"`
	Transports []string `json:"transports"`
	BackedUp   bool     `json:"backedUp"`
}

func isGlobalPasswordPolicy(policy string) bool {
	return policy == PasswordPolicyAllow || policy == PasswordPolicyRequireTOTP || policy == PasswordPolicyPasskeyOnly
}

// globalPasswordPolicy returns the policy for users without their own setting.
// Options saved before this setting existed hold an empty value.
func (ar *AuthRouter) globalPasswordPolicy() string {
	if ar.Options.PasswordLoginPolicy == "" {
		return PasswordPolicyAllow
	}
	return ar.Options.PasswordLoginPolicy
}

// passwordPolicyOf returns the policy that applies to a user once they have a passkey
func (ar *AuthRouter) passwordPolicyOf(user *User) string {
	if user.PasswordLoginPolicy != PasswordPolicyInherit {
		return user.PasswordLoginPolicy
	}
	return ar.globalPasswordPolicy()
}

// isPasswordLoginAllowed reports whether a user may currently sign in with their password.
// With PasswordPolicyRequireTOTP the TOTP code itself is enforced by the 2FA login step.
func (ar *AuthRouter) isPasswordLoginAllowed(user *User) bool {
	if len(user.PasskeyCredentials) == 0 {
		return true
	}
	switch ar.passwordPolicyOf(user) {
	case PasswordPolicyAllow:
		return true
	case PasswordPolicyRequireTOTP:
		return user.Enable2FA && user.TOTPSecret != ""
	default:
		return false
	}
}

// listPasskeys returns the passkeys of a user without their key material
func listPasskeys(user *User) []passkeyInfo {
	result := make([]passkeyInfo, len(user.PasskeyCredentials))
	for i, c := range user.PasskeyCredentials {
		result[i] = passkeyInfo{
			ID:         base64.RawURLEncoding.EncodeToString(c.ID),
			Name:       c.Name,
			CreatedAt:  c.CreatedAt,
			LastUsedAt: c.LastUsedAt,
			Transports: c.Transports,
			BackedUp:   c.BackupState,
		}
	}
	return result
}

// removePasskey drops the passkey with the given base64url encoded ID from the user record.
// The caller has to save the user.
func (u *User) removePasskey(encodedID string) error {
	rawID, err := base64.RawURLEncoding.DecodeString(encodedID)
	if err != nil {
		return errors.New("invalid credential id encoding")
	}
	for i, c := range u.PasskeyCredentials {
		if bytes.Equal(c.ID, rawID) {
			u.PasskeyCredentials = append(u.PasskeyCredentials[:i], u.PasskeyCredentials[i+1:]...)
			return nil
		}
	}
	return errors.New("credential not found")
}

/* Management API, only served on the management interface */

// HandleUserPasskeyList lists the passkeys of a user.
// GET username=<username>
func (ar *AuthRouter) HandleUserPasskeyList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		utils.SendErrorResponse(w, "method not allowed")
		return
	}

	user, err := ar.getUserByUsername(r.URL.Query().Get("username"))
	if err != nil {
		utils.SendErrorResponse(w, "user not found")
		return
	}

	js, _ := json.Marshal(listPasskeys(user))
	utils.SendJSONResponse(w, string(js))
}

// HandleUserPasskeyRemove removes one passkey of a user, or all of them with all=true.
// The user is signed out everywhere, as a removed passkey may have been lost or stolen.
// POST username=<username> and either id=<base64url credential ID> or all=true
func (ar *AuthRouter) HandleUserPasskeyRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		utils.SendErrorResponse(w, "method not allowed")
		return
	}

	username, err := utils.PostPara(r, "username")
	if err != nil {
		utils.SendErrorResponse(w, "missing username")
		return
	}

	user, err := ar.getUserByUsername(username)
	if err != nil {
		utils.SendErrorResponse(w, "user not found")
		return
	}

	if removeAll, _ := utils.PostBool(r, "all"); removeAll {
		user.PasskeyCredentials = nil
	} else {
		id, err := utils.PostPara(r, "id")
		if err != nil {
			utils.SendErrorResponse(w, "missing passkey id")
			return
		}
		if err := user.removePasskey(strings.TrimSpace(id)); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
	}

	if err := ar.saveUser(user, user.Username); err != nil {
		utils.SendErrorResponse(w, "failed to save user")
		return
	}
	ar.deleteAllSessionsOfUser(user.ID)

	if ar.Logger != nil {
		ar.Logger.PrintAndLog("zorxauth", fmt.Sprintf("Administrator removed passkeys of user %q, %d left", user.Username, len(user.PasskeyCredentials)), nil)
	}
	utils.SendOK(w)
}
