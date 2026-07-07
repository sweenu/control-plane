package routes

import (
	"bytes"
	"os"
	"text/template"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"
)

func RegisterTemplateRoutes(se *core.ServeEvent) {
	se.Router.GET("/templates/relay.toml", handleGenericRelayToml).Bind(apis.RequireAuth())
	se.Router.GET("/api/collections/relays/records/{id}/relay.toml", handleRelayToml).Bind(apis.RequireAuth())
}

type relayTomlData struct {
	URL        string
	KeyID      string
	PrivateKey string
	Issuer     string
}

func renderRelayToml(e *core.RequestEvent, data relayTomlData) error {
	tmplBytes, err := os.ReadFile("templates/relay.toml.tmpl")
	if err != nil {
		return e.InternalServerError("Template not found", nil)
	}

	tmpl, err := template.New("relay.toml").Parse(string(tmplBytes))
	if err != nil {
		return e.InternalServerError("Invalid template", nil)
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return e.InternalServerError("Failed to render template", nil)
	}

	return e.Blob(200, "text/plain", buf.Bytes())
}

// handleGenericRelayToml serves the config skeleton shown before a
// self-hosted relay is registered. It deliberately contains a placeholder
// instead of a signing key: keys are per-provider and only exist once the
// relay is registered, after which the real config is available from the
// relay's own relay.toml route (the plugin's "Relay Server Configuration"
// section).
func handleGenericRelayToml(e *core.RequestEvent) error {
	return renderRelayToml(e, relayTomlData{
		URL:        "{url}",
		KeyID:      "<shown in relay settings after registration>",
		PrivateKey: "<shown in relay settings after registration>",
		Issuer:     getIssuer(),
	})
}

// handleRelayToml serves the working config for a registered self-hosted
// relay. It contains the provider's HMAC signing key, so it is restricted to
// the relay's owners.
func handleRelayToml(e *core.RequestEvent) error {
	relayID := e.Request.PathValue("id")

	relay, err := e.App.FindRecordById("relays", relayID)
	if err != nil {
		return e.NotFoundError("Relay not found", nil)
	}

	_, err = e.App.FindFirstRecordByFilter(
		"relay_roles",
		"user = {:user} && relay = {:relay} && role = {:role}",
		dbx.Params{"user": e.Auth.Id, "relay": relay.Id, "role": ownerRoleID},
	)
	if err != nil {
		return e.ForbiddenError("Only relay owners can access the server configuration", nil)
	}

	provider, err := e.App.FindRecordById("providers", relay.GetString("provider"))
	if err != nil {
		return e.NotFoundError("Provider not found", nil)
	}

	keyRec, err := e.App.FindFirstRecordByFilter(
		"provider_keys",
		"provider = {:provider}",
		dbx.Params{"provider": provider.Id},
	)
	if err != nil {
		return e.NotFoundError("This relay's provider is operator-managed and has no downloadable configuration", nil)
	}

	return renderRelayToml(e, relayTomlData{
		URL:        provider.GetString("url"),
		KeyID:      keyRec.GetString("key_id"),
		PrivateKey: keyRec.GetString("key"),
		Issuer:     getIssuer(),
	})
}
