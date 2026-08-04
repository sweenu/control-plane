package migrations

import (
	"github.com/pocketbase/pocketbase/core"
	m "github.com/pocketbase/pocketbase/migrations"
)

func init() {
	// Named so it sorts (and therefore runs) after "zz_tighten_rules", whose
	// users view rule it corrects.
	m.Register(upUsersViewRuleAuthGuard, downUsersViewRuleAuthGuard, "zz_users_view_rule_auth_guard")
}

// The co-member view rule added in zz_tighten_rules is missing an
// authentication guard:
//
//	id = @request.auth.id || relay_roles_via_user.relay.relay_roles_via_relay.user ?= @request.auth.id
//
// For an anonymous request @request.auth.id is empty and the multi-valued
// "?=" comparison against the back-relation matches, so the whole rule
// evaluates true and every user record becomes world-readable (id, name,
// avatar, verified; the email stays hidden behind emailVisibility). The
// relay_invitations and subscriptions rules in the same migration already
// carry the "@request.auth.id != ''" guard — users was the one that didn't.
//
// Wrapping the existing clauses in that guard keeps co-member visibility
// (the plugin's member lists still render names and avatars) while denying
// unauthenticated reads. Only the view rule changes; the auth rule is left
// alone so no session is invalidated.
const usersCoMemberViewRule = "@request.auth.id != '' && (id = @request.auth.id || relay_roles_via_user.relay.relay_roles_via_relay.user ?= @request.auth.id)"

// unguardedUsersCoMemberViewRule is the rule as zz_tighten_rules left it,
// restored on down.
const unguardedUsersCoMemberViewRule = "id = @request.auth.id || relay_roles_via_user.relay.relay_roles_via_relay.user ?= @request.auth.id"

func upUsersViewRuleAuthGuard(app core.App) error {
	return setUsersViewRule(app, usersCoMemberViewRule)
}

func downUsersViewRuleAuthGuard(app core.App) error {
	return setUsersViewRule(app, unguardedUsersCoMemberViewRule)
}

func setUsersViewRule(app core.App, rule string) error {
	col, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		return err
	}
	col.ViewRule = &rule
	return app.Save(col)
}
