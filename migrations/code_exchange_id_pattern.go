package migrations

import (
	"fmt"

	"github.com/pocketbase/pocketbase/core"
	m "github.com/pocketbase/pocketbase/migrations"
)

func init() {
	// Named so it sorts (and therefore runs) after "relays" created the
	// code_exchange collection.
	m.Register(upCodeExchangeIDPattern, downCodeExchangeIDPattern, "zz_code_exchange_id_pattern")
}

// upCodeExchangeIDPattern relaxes the code_exchange id pattern to allow
// uppercase characters. The manual OAuth flow derives the record id from the
// first 15 characters of the OAuth state parameter, which PocketBase
// generates from a mixed-case alphabet, so the default lowercase-only id
// pattern would reject most states. It also adds the created timestamp the
// TTL cleanup in routes/oauth_redirect.go filters on.
func upCodeExchangeIDPattern(app core.App) error {
	return updateCodeExchange(app, `^[a-zA-Z0-9]+$`, true)
}

func downCodeExchangeIDPattern(app core.App) error {
	return updateCodeExchange(app, `^[a-z0-9]+$`, false)
}

func updateCodeExchange(app core.App, pattern string, withCreated bool) error {
	col, err := app.FindCollectionByNameOrId("code_exchange")
	if err != nil {
		return err
	}
	idField, ok := col.Fields.GetByName("id").(*core.TextField)
	if !ok {
		return fmt.Errorf("code_exchange id field is not a text field")
	}
	idField.Pattern = pattern

	hasCreated := col.Fields.GetByName("created") != nil
	if withCreated && !hasCreated {
		col.Fields.Add(&core.AutodateField{Name: "created", OnCreate: true})
	} else if !withCreated && hasCreated {
		col.Fields.RemoveByName("created")
	}

	return app.Save(col)
}
