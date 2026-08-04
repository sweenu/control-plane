package migrations

import (
	"github.com/pocketbase/pocketbase/core"
	m "github.com/pocketbase/pocketbase/migrations"
)

func init() {
	m.Register(upAuthTokenDuration, downAuthTokenDuration, "zz_auth_token_duration")
}

// The plugin has no refresh token: the PocketBase auth JWT *is* the session,
// stored in localStorage and considered valid purely on its exp claim. It is
// only extended while Obsidian runs (once on plugin load, then every 24h), and
// a refresh that fails — laptop offline at startup, control plane restarting —
// leaves the original expiry in place. With PocketBase's 7 day default that
// makes a signed-in vault lapse back to the login screen surprisingly often.
//
// 90 days gives the daily refresh a wide margin without keeping tokens alive
// indefinitely. Deployments that want a different window can change it in the
// admin UI (users → Options → Auth token duration); this migration only sets
// the starting value.
const usersAuthTokenDuration = 7776000 // 90 days

// pocketBaseDefaultAuthTokenDuration is the value PocketBase assigns to new
// auth collections, restored on down.
const pocketBaseDefaultAuthTokenDuration = 604800 // 7 days

func upAuthTokenDuration(app core.App) error {
	return setUsersAuthTokenDuration(app, usersAuthTokenDuration)
}

func downAuthTokenDuration(app core.App) error {
	return setUsersAuthTokenDuration(app, pocketBaseDefaultAuthTokenDuration)
}

// setUsersAuthTokenDuration only touches the duration. Changing a collection's
// auth *rule* would make PocketBase rotate the token secret and sign every
// user out; the duration is safe to change in place.
func setUsersAuthTokenDuration(app core.App, seconds int64) error {
	col, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		return err
	}
	col.AuthToken.Duration = seconds
	return app.Save(col)
}
