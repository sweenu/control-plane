package migrations

import (
	"github.com/pocketbase/pocketbase/core"
	m "github.com/pocketbase/pocketbase/migrations"
	"github.com/pocketbase/pocketbase/tools/types"
)

func init() {
	// Named so it sorts (and therefore runs) after every collection exists.
	m.Register(upTightenRules, downTightenRules, "zz_tighten_rules")
}

// upTightenRules narrows API rules that were previously open to every
// authenticated user:
//
//   - relay_invitations carry the join key (a bearer secret for relay
//     membership), so listing/viewing them is restricted to members of the
//     relay they belong to.
//   - subscriptions are billing records; restricted to the subscription's
//     user or members of its relay.
//   - users gains a view rule that lets members of a shared relay see each
//     other (PocketBase's default only allows viewing yourself, which made
//     the plugin's member lists render without names or avatars).
func upTightenRules(app core.App) error {
	invitations, err := app.FindCollectionByNameOrId("relay_invitations")
	if err != nil {
		return err
	}
	memberRule := "@request.auth.id != '' && relay.relay_roles_via_relay.user ?= @request.auth.id"
	invitations.ListRule = types.Pointer(memberRule)
	invitations.ViewRule = types.Pointer(memberRule)
	if err := app.Save(invitations); err != nil {
		return err
	}

	subscriptions, err := app.FindCollectionByNameOrId("subscriptions")
	if err != nil {
		return err
	}
	subsRule := "@request.auth.id != '' && (user = @request.auth.id || relay.relay_roles_via_relay.user ?= @request.auth.id)"
	subscriptions.ListRule = types.Pointer(subsRule)
	subscriptions.ViewRule = types.Pointer(subsRule)
	if err := app.Save(subscriptions); err != nil {
		return err
	}

	users, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		return err
	}
	coMemberRule := "id = @request.auth.id || relay_roles_via_user.relay.relay_roles_via_relay.user ?= @request.auth.id"
	users.ViewRule = types.Pointer(coMemberRule)
	return app.Save(users)
}

func downTightenRules(app core.App) error {
	invitations, err := app.FindCollectionByNameOrId("relay_invitations")
	if err != nil {
		return err
	}
	authRule := "@request.auth.id != ''"
	invitations.ListRule = types.Pointer(authRule)
	invitations.ViewRule = types.Pointer(authRule)
	if err := app.Save(invitations); err != nil {
		return err
	}

	subscriptions, err := app.FindCollectionByNameOrId("subscriptions")
	if err != nil {
		return err
	}
	subscriptions.ListRule = types.Pointer(authRule)
	subscriptions.ViewRule = types.Pointer(authRule)
	if err := app.Save(subscriptions); err != nil {
		return err
	}

	users, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		return err
	}
	users.ViewRule = types.Pointer("id = @request.auth.id")
	return app.Save(users)
}
