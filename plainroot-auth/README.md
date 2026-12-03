# Plainroot Auth

Plainroot Auth provides a versioned C API for provider profile references and
credential lifecycle. The desktop Secret Service backend uses libsecret and
GIO privately. Applications can build without linking this optional library.

The initial profile types resolve existing GitHub PAT and OpenAI API-key items
in place by the IDE schema, provider and profile name. Lookup also finds locked
items and distinguishes ambiguous matches. New items use the same schema so
old IDE builds can still resolve them. Probing reports credential presence and leaves the value in the keyring.
Provider operations attach authorization only to their fixed destinations.
OpenAI Responses and GitHub account lookup deliver response events without
returning the credential. A reviewed GitHub push can request a sealed Git
configuration descriptor with its authorization scoped to GitHub.

Run keyring access on a worker. Reads and OAuth refresh stay silent. For a
user-initiated save or removal, create an interactive operation with
`plainroot_auth_operation_create_interactive_v1`. This lets the desktop
keyring show any required confirmation or initialize its default collection
on the first save. A noninteractive mutation returns
`PLAINROOT_AUTH_INTERACTION_REQUIRED` when it needs confirmation. On a
locked result, offer an explicit unlock and retry. A service outage
preserves the profile, and an uncertain write requires reconciliation
before reporting success.

Inspect a profile with `plainroot_auth_profile_get_view_v1`. It returns the
local name, the REST origin, connector capabilities and the keyring state. A
saved OAuth profile also reports its verified account ID and refresh expiry.
The value of a static credential stays in the keyring during inspection.

The GitHub device API starts an interactive transaction with the public client
ID of a GitHub App that has device authorization enabled. The caller shows the
GitHub verification URL and code, then polls on a worker at the delay returned
in the view. After the provider verifies the account, the device handle can
perform GitHub operations until its access token expires. A verified account
can be saved to an OAuth profile in the keyring. Refreshes coordinate by
profile across cooperating processes and record pending state before
exchanging a rotating refresh token. Auth also records the expected
generation or completed removal under `$XDG_STATE_HOME/plainroot/auth`
(`~/.local/state/plainroot/auth` by default). Those files contain generation
identifiers only. If the keyring rolls back a write or an exchange has an
uncertain outcome, Auth requires a fresh sign-in before using the profile.

Use `just test-project plainroot-auth` from the API workspace after enabling
tests. The credential tests run on a private session bus and seed only
synthetic values.
