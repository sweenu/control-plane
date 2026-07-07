package migrations

import (
	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
	m "github.com/pocketbase/pocketbase/migrations"
)

func init() {
	// Named so it sorts (and therefore runs) after "relays".
	m.Register(upProviderKeys, downProviderKeys, "relays_provider_keys")
}

// upProviderKeys moves HMAC signing keys out of the API-readable providers
// collection into a superuser-only provider_keys collection.
//
// Token signing secrets used to live in providers.public_key, which every
// authenticated user can read. After this migration providers.public_key
// only carries the key id as a non-secret marker (the plugin uses the field's
// truthiness to decide whether to show the "Relay Server Configuration"
// section), and the actual key material is only reachable through server-side
// code and the owner-gated relay.toml route.
func upProviderKeys(app core.App) error {
	providersCol, err := app.FindCollectionByNameOrId("providers")
	if err != nil {
		return err
	}

	if _, err := app.FindCollectionByNameOrId("provider_keys"); err != nil {
		col := core.NewBaseCollection("provider_keys")
		// No API rules: superuser-only, never served to clients.
		col.Fields.Add(
			&core.RelationField{Name: "provider", CollectionId: providersCol.Id, MaxSelect: 1, Required: true, CascadeDelete: true},
			&core.TextField{Name: "key", Required: true},
			&core.TextField{Name: "key_id"},
		)
		if err := app.Save(col); err != nil {
			return err
		}
	}

	keysCol, err := app.FindCollectionByNameOrId("provider_keys")
	if err != nil {
		return err
	}

	providers, err := app.FindAllRecords("providers")
	if err != nil {
		return err
	}
	for _, provider := range providers {
		key := provider.GetString("public_key")
		keyID := provider.GetString("key_id")
		if key == "" || key == keyID {
			continue
		}

		if provider.GetBool("self_hosted") {
			existing, _ := app.FindFirstRecordByFilter(
				"provider_keys",
				"provider = {:provider}",
				dbx.Params{"provider": provider.Id},
			)
			if existing == nil {
				rec := core.NewRecord(keysCol)
				rec.Set("provider", provider.Id)
				rec.Set("key", key)
				rec.Set("key_id", keyID)
				if err := app.Save(rec); err != nil {
					return err
				}
			}
			// Keep the field truthy for the plugin UI, but non-secret.
			provider.Set("public_key", keyID)
		} else {
			// Default (operator-managed) providers were storing the global
			// RELAY_HMAC_KEY. Tokens for them are signed with the env key, and
			// their servers are configured by the operator, so no relay.toml
			// section is needed: scrub the field entirely.
			provider.Set("public_key", "")
		}
		if err := app.Save(provider); err != nil {
			return err
		}
	}

	return nil
}

// downProviderKeys drops the provider_keys collection. The keys scrubbed from
// providers.public_key are not restored.
func downProviderKeys(app core.App) error {
	col, err := app.FindCollectionByNameOrId("provider_keys")
	if err != nil {
		return err
	}
	return app.Delete(col)
}
