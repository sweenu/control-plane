package migrations

import (
	"github.com/pocketbase/pocketbase/core"
	m "github.com/pocketbase/pocketbase/migrations"
)

func init() {
	// Named so it sorts (and therefore runs) after "relays_provider_keys".
	m.Register(upProviderKeysKeyType, downProviderKeysKeyType, "zz_provider_keys_key_type")
}

// upProviderKeysKeyType adds a key_type field to provider_keys so a key can
// be an Ed25519 seed ("ed25519") instead of an HMAC secret. Existing records
// keep an empty value, which the signing code treats as legacy HMAC.
func upProviderKeysKeyType(app core.App) error {
	col, err := app.FindCollectionByNameOrId("provider_keys")
	if err != nil {
		return err
	}
	if col.Fields.GetByName("key_type") != nil {
		return nil
	}
	col.Fields.Add(&core.TextField{Name: "key_type"})
	return app.Save(col)
}

func downProviderKeysKeyType(app core.App) error {
	col, err := app.FindCollectionByNameOrId("provider_keys")
	if err != nil {
		return err
	}
	if col.Fields.GetByName("key_type") == nil {
		return nil
	}
	col.Fields.RemoveByName("key_type")
	return app.Save(col)
}
