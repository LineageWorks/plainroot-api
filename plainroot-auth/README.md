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

Run probe, save and removal on a worker. They perform no implicit keyring
unlock. On a locked result, offer the user an explicit unlock and try the
operation again. A service outage preserves the profile name. An uncertain
write requires reconciliation before reporting success or retrying. The
caller can cancel a worker operation through its opaque cancellation handle.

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
exchanging a rotating refresh token. An uncertain exchange or write leaves
the pending marker in place and requires a fresh sign-in.

Use `just test-project plainroot-auth` from the API workspace after enabling
tests. The credential tests run on a private session bus and seed only
synthetic values.
