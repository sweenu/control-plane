package routes

import (
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"
)

// The manual OAuth flow (the plugin's fallback on mobile, and the default on
// iOS) has no realtime connection to receive the OAuth code on: the plugin
// opens the provider's auth page in the system browser and then polls the
// code_exchange collection for a record whose id is the first 15 characters
// of the OAuth state. PocketBase's built-in GET /api/oauth2-redirect handler
// only forwards the code to realtime subscribers (the automatic flow), so
// this middleware additionally persists it for the pollers.
func RegisterOAuthRedirectHook(se *core.ServeEvent) {
	se.Router.BindFunc(func(e *core.RequestEvent) error {
		if e.Request.Method == http.MethodGet && e.Request.URL.Path == "/api/oauth2-redirect" {
			storeCodeExchange(e)
		}
		return e.Next()
	})
}

// PocketBase generates OAuth states from a mixed-case alphanumeric alphabet.
// The record id (state[:15]) must satisfy the code_exchange id pattern, so
// reject anything else outright.
var oauthStateRe = regexp.MustCompile(`^[a-zA-Z0-9]{15,128}$`)

const codeExchangeTTL = 10 * time.Minute

// storeCodeExchange is best-effort: any failure is logged and the request
// continues to PocketBase's own redirect handler so the automatic flow is
// never affected.
func storeCodeExchange(e *core.RequestEvent) {
	query := e.Request.URL.Query()
	state := query.Get("state")
	code := query.Get("code")
	if code == "" || len(code) > 1024 || !oauthStateRe.MatchString(state) {
		return
	}
	recordID := state[:15]

	deleteExpiredCodeExchanges(e.App)

	// First write wins: a second redirect for the same state (e.g. a browser
	// retry) must not overwrite the code the plugin may already be reading.
	if _, err := e.App.FindRecordById("code_exchange", recordID); err == nil {
		return
	}

	col, err := e.App.FindCollectionByNameOrId("code_exchange")
	if err != nil {
		e.App.Logger().Warn("code_exchange collection missing", slog.String("error", err.Error()))
		return
	}

	rec := core.NewRecord(col)
	rec.Id = recordID
	rec.Set("code", code)
	if err := e.App.Save(rec); err != nil {
		e.App.Logger().Warn("failed to store oauth code for manual flow", slog.String("error", err.Error()))
	}
}

// deleteExpiredCodeExchanges opportunistically removes stale entries. OAuth
// codes are short-lived, single-use and PKCE-bound, but there is no reason to
// keep them around after the polling window (30s in the plugin) has passed.
func deleteExpiredCodeExchanges(app core.App) {
	cutoff := time.Now().UTC().Add(-codeExchangeTTL).Format(types.DefaultDateLayout)
	stale, err := app.FindRecordsByFilter(
		"code_exchange",
		"created < {:cutoff}",
		"", 200, 0,
		dbx.Params{"cutoff": cutoff},
	)
	if err != nil {
		return
	}
	for _, rec := range stale {
		if err := app.Delete(rec); err != nil {
			app.Logger().Warn("failed to delete stale code_exchange record", slog.String("id", rec.Id))
		}
	}
}
