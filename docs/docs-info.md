While developing the connector, please fill out this form. This information is needed to write docs and to help other users set up the connector.

## Connector capabilities

1. What resources does the connector sync?

   > - **Users**: Cloudflare account members and Zero Trust Access users.
   > - **Access groups**: each has a `member` entitlement.
   > - **Roles**: account roles, each with an `assigned` entitlement.

2. Can the connector provision any resources? If so, which ones?

   > Yes, when provisioning is enabled:
   >
   > - **Access group membership**: grant adds an `email` rule to the group's `Include` list; revoke removes it.
   > - **Account roles**: grant and revoke, for account members only.
   >
   > The connector does not create or delete accounts, and has no custom actions.

## Connector credentials

1. What credentials or information are needed to set up the connector? (For example, API key, client ID and secret, domain, etc.)

   > The Cloudflare **account ID**, plus one of:
   >
   > - **API token** (default).
   > - **Global API key and account email**. A self-hosted connector also needs `BATON_AUTH_METHOD=api-key-group`.

2. For each item in the list above:
   - How does a user create or look up that credential or info? Please include links to (non-gated) documentation, screenshots (of the UI or of gated docs), or a video of the process.

     > - **Account ID**: [Find account and zone IDs](https://developers.cloudflare.com/fundamentals/account/find-account-and-zone-ids/).
     > - **API token**: [Create an API token](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/).
     > - **Global API key**: [Get the Global API key](https://developers.cloudflare.com/fundamentals/api/get-started/keys/). Cloudflare calls this method legacy and recommends API tokens.

   - Does the credential need any specific scopes or permissions? If so, list them here.

     > The API token needs the account permissions in the table below. The Global API key takes no scopes: it has all of its user's access.

   - If applicable: Is the list of scopes or permissions different to sync (read) versus provision (read-write)? If so, list the difference here.

     > | Permission | Sync | Sync and provision |
     > | --- | --- | --- |
     > | Access: Organizations, Identity Providers, and Groups | Read | Edit |
     > | Access: Users | Read | Read |
     > | Account Settings | Read | Edit |

   - What level of access or permissions does the user need in order to create the credentials? (For example, must be a super administrator, must have access to the admin console, etc.)

     > Super Administrator on the Cloudflare account.

## Known limitations

`docs/connector.mdx` has the customer-facing wording for every item except the rate limit.

- **Group rules**: only `email`, `email_domain` and `everyone` are fully evaluated. Rules that name identities in another directory (email lists, IdP group claims, service tokens) can make membership over- or under-reported. Rules about the request, such as `ip` or `geo`, are skipped. A group whose `Include` list has no evaluated rule reports no members.
- **Nested groups**: followed in `Include` only, and not reported when the outer group also has `Require` or `Exclude` rules that restrict membership.
- **Group revokes**: refused when access comes from a broad rule or from the group's only `Include` rule. A revoke of nested membership leaves the access in place.
- **Access-only users**: show no group memberships or roles. A group grant to one can add a rule in Cloudflare, but later syncs do not report the membership.
- **Pending invitations**: a member Cloudflare has not assigned a user ID yet is not synced until the invitation is accepted.
- **Domain Scoped Roles**: a grant applies to the whole account. A revoke removes the role from every policy the member has.
- **Refresh and concurrency**: changes made in Cloudflare appear after the next full sync. Simultaneous changes to the same group or member can overwrite each other.
- **Last role**: a member's last role cannot be revoked.
- **Rate limit**: the connector sends at most 4 requests per second, to stay within [Cloudflare's limit](https://developers.cloudflare.com/fundamentals/api/reference/limits/) of 1,200 requests per 5 minutes per user. That limit is shared with the user's dashboard and other API activity.
