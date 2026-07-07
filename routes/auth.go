package routes

import (
	"encoding/base64"
	"fmt"
	"os"
	"time"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"

	"relay-control-plane/cwt"
)

const ownerRoleID = "2arnubkcv7jpce8"
const memberRoleID = "x6lllh2qsf9lxk6"

type relayAuth struct {
	Relay         *core.Record
	Provider      *core.Record
	Authorization string
	ProviderURL   string
}

// resolveRelayAuth loads the relay, verifies user access, and determines authorization level.
// relayID can be either a PocketBase record ID or a relay guid.
func resolveRelayAuth(e *core.RequestEvent, relayID string) (*relayAuth, error) {
	relay, err := e.App.FindRecordById("relays", relayID)
	if err != nil {
		// Fall back to lookup by guid
		relay, err = e.App.FindFirstRecordByFilter(
			"relays",
			"guid = {:guid}",
			dbx.Params{"guid": relayID},
		)
		if err != nil {
			return nil, e.NotFoundError("Relay not found", nil)
		}
	}

	userID := e.Auth.Id
	relayRole, err := e.App.FindFirstRecordByFilter(
		"relay_roles",
		"user = {:user} && relay = {:relay}",
		dbx.Params{"user": userID, "relay": relay.Id},
	)
	if err != nil {
		return nil, e.ForbiddenError("No access to this relay", nil)
	}

	roleID := relayRole.GetString("role")
	authorization := "read-only"
	if roleID == ownerRoleID || roleID == memberRoleID {
		authorization = "full"
	}

	providerID := relay.GetString("provider")
	provider, err := e.App.FindRecordById("providers", providerID)
	if err != nil {
		return nil, e.NotFoundError("Provider not found", nil)
	}

	return &relayAuth{
		Relay:         relay,
		Provider:      provider,
		Authorization: authorization,
		ProviderURL:   provider.GetString("url"),
	}, nil
}

// resolveSigningKey returns the signing key used for tokens of the given
// provider. Self-hosted providers have their own key stored in the
// superuser-only provider_keys collection; everything else falls back to the
// global environment key: RELAY_ED25519_SEED (preferred, asymmetric) or
// RELAY_HMAC_KEY (legacy, shared secret).
func resolveSigningKey(app core.App, provider *core.Record) (cwt.Key, error) {
	if provider != nil {
		rec, err := app.FindFirstRecordByFilter(
			"provider_keys",
			"provider = {:provider}",
			dbx.Params{"provider": provider.Id},
		)
		if err == nil && rec.GetString("key") != "" {
			raw, err := base64.StdEncoding.DecodeString(rec.GetString("key"))
			if err != nil {
				return cwt.Key{}, fmt.Errorf("invalid provider key: %w", err)
			}
			return cwt.Key{
				Type:  rec.GetString("key_type"), // "" means legacy HMAC
				Bytes: raw,
				ID:    rec.GetString("key_id"),
			}, nil
		}
	}

	if seedB64 := os.Getenv("RELAY_ED25519_SEED"); seedB64 != "" {
		seed, err := base64.StdEncoding.DecodeString(seedB64)
		if err != nil {
			return cwt.Key{}, fmt.Errorf("invalid RELAY_ED25519_SEED: %w", err)
		}
		return cwt.Key{Type: cwt.KeyTypeEd25519, Bytes: seed, ID: getSigningKeyID()}, nil
	}

	key, err := getHMACKey()
	if err != nil {
		return cwt.Key{}, err
	}
	return cwt.Key{Type: cwt.KeyTypeHMAC, Bytes: key, ID: getSigningKeyID()}, nil
}

// checkFolderAccess enforces private shared folders on token issuance: for a
// private folder, the user needs a shared_folder_role. folderGuid may be a
// shared_folders guid or record id; unknown folders are allowed through since
// relay membership was already verified (folder records can lag behind doc
// creation).
func checkFolderAccess(e *core.RequestEvent, relay *core.Record, folderGuid string, userID string) error {
	if folderGuid == "" {
		return nil
	}

	folder, err := e.App.FindFirstRecordByFilter(
		"shared_folders",
		"(guid = {:guid} || id = {:guid}) && relay = {:relay}",
		dbx.Params{"guid": folderGuid, "relay": relay.Id},
	)
	if err != nil {
		return nil
	}

	if !folder.GetBool("private") {
		return nil
	}

	_, err = e.App.FindFirstRecordByFilter(
		"shared_folder_roles",
		"user = {:user} && shared_folder = {:folder}",
		dbx.Params{"user": userID, "folder": folder.Id},
	)
	if err != nil {
		return e.ForbiddenError("No access to this folder", nil)
	}
	return nil
}

func getHMACKey() ([]byte, error) {
	keyB64 := os.Getenv("RELAY_HMAC_KEY")
	if keyB64 == "" {
		return nil, fmt.Errorf("neither RELAY_ED25519_SEED nor RELAY_HMAC_KEY is set")
	}
	return base64.StdEncoding.DecodeString(keyB64)
}

// getSigningKeyID returns the kid for the global environment key.
// RELAY_HMAC_KEY_ID is honored as a legacy alias.
func getSigningKeyID() string {
	if kid := os.Getenv("RELAY_SIGNING_KEY_ID"); kid != "" {
		return kid
	}
	if kid := os.Getenv("RELAY_HMAC_KEY_ID"); kid != "" {
		return kid
	}
	return "default"
}

func getIssuer() string {
	issuer := os.Getenv("RELAY_ISSUER")
	if issuer == "" {
		return cwt.DefaultIssuer
	}
	return issuer
}

func expiryTime(seconds int) int64 {
	return time.Now().Unix() + int64(seconds)
}
