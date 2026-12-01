package connector

import (
	"context"
	"testing"

	"github.com/conductorone/baton-cloudflare-zero-trust/pkg/client"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	"github.com/stretchr/testify/require"
)

func TestIncludeRuleEmail(t *testing.T) {
	tests := []struct {
		name  string
		rule  interface{}
		want  string
		found bool
	}{
		{"email rule", emailRule("a@x.com"), "a@x.com", true},
		{"email_domain rule", emailDomainRule("x.com"), "", false},
		{"everyone rule", everyoneRule(), "", false},
		{"nested group rule", groupRule("eng"), "", false},
		{"geo rule", geoRule("US"), "", false},
		{"not a map", "garbage", "", false},
		{"email sub-map missing", map[string]interface{}{"email": "a@x.com"}, "", false},
		{"email value not a string", map[string]interface{}{"email": map[string]interface{}{"email": 42}}, "", false},
		{"email value empty", map[string]interface{}{"email": map[string]interface{}{"email": ""}}, "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := includeRuleEmail(tt.rule)
			require.Equal(t, tt.found, ok)
			require.Equal(t, tt.want, got)
		})
	}
}

// TestFilterIncludeEmail covers the filter Revoke applies to a group's
// Include list. It calls the production function rather than restating the
// loop, so a regression in Revoke's filtering is caught here.
func TestFilterIncludeEmail(t *testing.T) {
	original := []interface{}{
		emailRule("keep@x.com"),
		everyoneRule(),
		emailRule("revoke@x.com"),
		groupRule("eng"),
		emailDomainRule("x.com"),
	}

	t.Run("removes only the named address", func(t *testing.T) {
		rebuilt, found := filterIncludeEmail(original, "revoke@x.com")

		require.True(t, found)
		require.Equal(t, []interface{}{
			emailRule("keep@x.com"),
			everyoneRule(),
			groupRule("eng"),
			emailDomainRule("x.com"),
		}, rebuilt, "every rule other than the revoked email survives")
	})

	t.Run("matches the address case-insensitively", func(t *testing.T) {
		rebuilt, found := filterIncludeEmail(original, "REVOKE@X.COM")

		require.True(t, found, "Cloudflare addresses are compared case-insensitively")
		require.Len(t, rebuilt, 4)
	})

	t.Run("reports not found when no email rule names the address", func(t *testing.T) {
		rebuilt, found := filterIncludeEmail(original, "absent@x.com")

		require.False(t, found)
		require.Equal(t, original, rebuilt, "the list is unchanged when nothing matched")
	})

	t.Run("empty include list", func(t *testing.T) {
		rebuilt, found := filterIncludeEmail(nil, "a@x.com")

		require.False(t, found)
		require.Empty(t, rebuilt)
	})
}

// TestRevokeDecision drives the production decision function, so the ordering
// between the still-a-member check and the not-found case is pinned here
// rather than restated.
func TestRevokeDecision(t *testing.T) {
	const email = "jane@x.com"

	tests := []struct {
		name  string
		group client.AccessGroup
		want  revokeOutcome
	}{
		{
			name:  "own email rule is the only source of membership",
			group: client.AccessGroup{Include: []interface{}{emailRule(email), emailRule("other@x.com")}},
			want:  revokeRemoveRule,
		},
		{
			name:  "email rule alongside a domain rule that still admits them",
			group: client.AccessGroup{Include: []interface{}{emailRule(email), emailDomainRule("x.com")}},
			want:  revokeBlocked,
		},
		{
			name:  "email rule alongside an everyone rule",
			group: client.AccessGroup{Include: []interface{}{emailRule(email), everyoneRule()}},
			want:  revokeBlocked,
		},
		{
			name:  "membership comes only from a domain rule",
			group: client.AccessGroup{Include: []interface{}{emailDomainRule("x.com")}},
			want:  revokeBlocked,
		},
		{
			name:  "no rule admits them",
			group: client.AccessGroup{Include: []interface{}{emailRule("other@x.com"), emailDomainRule("y.com")}},
			want:  revokeNotAMember,
		},
		{
			name:  "a nested group rule is not evaluated, so it does not block the revoke",
			group: client.AccessGroup{Include: []interface{}{emailRule(email), groupRule("eng")}},
			want:  revokeRemoveRule,
		},
		{
			// Without applying Exclude, a broad Include rule would report
			// this user as still a member and send the operator after a rule
			// that is not granting them anything.
			name: "a broad Include rule the user is excluded from",
			group: client.AccessGroup{
				Include: []interface{}{emailDomainRule("x.com")},
				Exclude: []interface{}{emailRule(email)},
			},
			want: revokeNotAMember,
		},
		{
			name: "a broad Include rule the user fails Require for",
			group: client.AccessGroup{
				Include: []interface{}{everyoneRule()},
				Require: []interface{}{emailDomainRule("corp.com")},
			},
			want: revokeNotAMember,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, got := revokeDecision(&tt.group, email)
			require.Equal(t, tt.want, got)
		})
	}

	t.Run("their own email rule but Require keeps them out", func(t *testing.T) {
		grp := client.AccessGroup{
			Include: []interface{}{emailRule(email)},
			Require: []interface{}{emailDomainRule("corp.com")},
		}

		_, got := revokeDecision(&grp, email)

		require.Equal(t, revokeNotAMember, got,
			"a rule naming someone Require keeps out is not granting them anything, so there is nothing to revoke")
	})

	t.Run("their own email rule but Exclude keeps them out", func(t *testing.T) {
		grp := client.AccessGroup{
			Include: []interface{}{emailRule(email)},
			Exclude: []interface{}{emailRule(email)},
		}

		_, got := revokeDecision(&grp, email)

		require.Equal(t, revokeNotAMember, got)
	})

	// Cloudflare rejects a group with an empty Include list, so Revoke guards
	// on the filtered list being empty. This pins the case that reaches it.
	t.Run("revoking the only member empties the include list", func(t *testing.T) {
		grp := client.AccessGroup{Include: []interface{}{emailRule(email)}}

		include, got := revokeDecision(&grp, email)

		require.Equal(t, revokeRemoveRule, got)
		require.Empty(t, include, "the guard in Revoke refuses rather than PUT an empty include")
	})
}

// TestHasEvaluableRule covers the guard behind the "this group reports no
// members" log: an Include list with nothing evaluable cannot be decided, and
// the empty result is a gap rather than an answer.
func TestHasEvaluableRule(t *testing.T) {
	require.True(t, hasEvaluableRule([]interface{}{geoRule("US"), emailRule("a@x.com")}))
	require.True(t, hasEvaluableRule([]interface{}{everyoneRule()}))
	require.False(t, hasEvaluableRule([]interface{}{geoRule("US"), groupRule("eng")}))
	require.False(t, hasEvaluableRule([]interface{}{map[string]interface{}{"okta": map[string]interface{}{"name": "eng"}}}))
	require.False(t, hasEvaluableRule(nil))
}

// TestIsMember pins the shared membership predicate that Grants, Grant and
// Revoke all work from. Grant depends on it to report GrantAlreadyExists for
// someone already admitted by a broad rule, rather than writing a redundant
// rule that would then block their revoke.
func TestIsMember(t *testing.T) {
	const email = "jane@x.com"
	user := client.AccessUser{Email: email}

	tests := []struct {
		name  string
		group client.AccessGroup
		want  bool
	}{
		{
			name:  "named directly",
			group: client.AccessGroup{Include: []interface{}{emailRule(email)}},
			want:  true,
		},
		{
			name:  "admitted by everyone without a rule of their own",
			group: client.AccessGroup{Include: []interface{}{everyoneRule()}},
			want:  true,
		},
		{
			name:  "admitted by their email domain",
			group: client.AccessGroup{Include: []interface{}{emailDomainRule("x.com")}},
			want:  true,
		},
		{
			name: "named directly but excluded",
			group: client.AccessGroup{
				Include: []interface{}{emailRule(email)},
				Exclude: []interface{}{emailRule(email)},
			},
			want: false,
		},
		{
			name: "named directly but fails Require",
			group: client.AccessGroup{
				Include: []interface{}{emailRule(email)},
				Require: []interface{}{emailDomainRule("corp.com")},
			},
			want: false,
		},
		{
			name:  "not named at all",
			group: client.AccessGroup{Include: []interface{}{emailRule("other@x.com")}},
			want:  false,
		},
		{
			// Nesting is resolved by C1 graph expansion, not here, so this
			// predicate cannot see membership that comes only through it.
			name:  "member only through a nested group is not visible here",
			group: client.AccessGroup{Include: []interface{}{groupRule("eng")}},
			want:  false,
		},
		{
			name:  "an unevaluable Require does not keep them out",
			group: client.AccessGroup{Include: []interface{}{emailRule(email)}, Require: []interface{}{geoRule("US")}},
			want:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isMember(&tt.group, tt.group.Include, user))
		})
	}
}

// TestStaticEntitlementTemplate pins the two template fields the SDK's
// per-resource expansion depends on. NewAssignmentEntitlement defaults
// DisplayName to the slug, and syncStaticEntitlementsForResourceType
// substitutes the group's own name only when the template's is empty — so
// leaving the option off, rather than clearing it, makes every group's
// entitlement render as "member".
func TestStaticEntitlementTemplate(t *testing.T) {
	g := &groupBuilder{resourceType: groupResourceType}

	ents, _, err := g.StaticEntitlements(context.Background(), rs.SyncOpAttrs{})
	require.NoError(t, err)
	require.Len(t, ents, 1)

	require.Empty(t, ents[0].GetDisplayName(),
		"must be empty so the SDK substitutes each group's own name")
	require.NotEmpty(t, ents[0].GetDescription(),
		"the group resource carries no description to fall back to")
	require.Equal(t, memberRole, ents[0].GetSlug())
}

// TestGetEmailFromUserTrait_EmptyProfileValue covers the path where the
// profile has no email field: an absent value reads as ("", nil), and
// returning it would let Grant write an Include rule naming nobody.
func TestGetEmailFromUserTrait_EmptyProfileValue(t *testing.T) {
	resource, err := rs.NewUserResource("no-email-here", userResourceType, "u1", nil)
	require.NoError(t, err)

	email, err := getEmailFromUserTrait(resource)

	require.Error(t, err, "an unresolvable address must be an error, not an empty string")
	require.Empty(t, email)
}

func TestGroupGrantsBatch(t *testing.T) {
	groups := make([]client.AccessGroup, 5)
	grantsOf := func(n int) func(*client.AccessGroup) []*v2.Grant {
		return func(*client.AccessGroup) []*v2.Grant { return make([]*v2.Grant, n) }
	}

	tests := []struct {
		name      string
		start     int
		perGroup  int
		wantCount int
		wantNext  int
	}{
		{"all groups fit", 0, 10, 50, 5},
		{"resumes from offset", 3, 10, 20, 5},
		{"stops at the first group boundary past the limit", 0, maxGrantsPerResponse/2 + 1, maxGrantsPerResponse + 2, 2},
		{"one group over the limit is returned whole", 0, maxGrantsPerResponse * 3, maxGrantsPerResponse * 3, 1},
		{"no grants still walks every group", 0, 0, 0, 5},
		{"offset past the end returns nothing", 5, 10, 0, 5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, next := groupGrantsBatch(groups, tt.start, grantsOf(tt.perGroup))
			require.Len(t, got, tt.wantCount)
			require.Equal(t, tt.wantNext, next)
		})
	}
}
