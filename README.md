# scryer-media-auth
Sign-in library: OpenID Connect, OAuth 2, passkeys and one-time codes.

- OpenID Connect: `scryer_media_auth::oidc`
- OAuth 2: `scryer_media_auth::client`, `linking` and `pkce`
- Passkeys: `scryer_media_auth::passkey`, with the `passkey` feature
- One-time codes: `scryer_media_auth::otp`, with the `otp` feature

The crate opens no connection, reads no clock and stores nothing. The caller supplies:

- `HttpTransport`: sends one bounded request and returns the answer. It checks certificates, follows no redirect and sets its own time limit.
- The time, as `now`, wherever a token or a cache is checked.
- `RandomSource`: `OsRandom` uses the operating system's generator, and nothing is started when it fails.

Every refusal is an `Error` with a stable `Reason` code. Secrets, tokens and codes never appear in errors or `Debug` output.

## Linking to another app

`scryer_media_auth::linking` is for a public client: it reads the server's metadata (RFC 8414), registers itself (RFC 7591), exchanges the code with PKCE S256, refreshes and revokes (RFC 7009). The issuer may use `http` or `https`, and every endpoint must be on the issuer's scheme, host and port. The metadata is read from the RFC 8414 address; when that answers 404 and the issuer has a path, from `{issuer}/.well-known/oauth-authorization-server`.

```rust,ignore
let server = linking::fetch_server_metadata(&http, "https://app.example.com").await?;
let request = RegistrationRequest { client_name: "My app", redirect_uris: &[callback], client_uri: None, software_id: None };
let registered = linking::register_client(&http, &server, &request).await?;

let client = ClientConfig::public(&registered.client_id, callback)?;
let start = client::authorization_url(&server.authorization_server(), &client, &scopes, &[], &OsRandom)?;
// Keep `start.state` and `start.code_verifier`, send the browser to `start.url`, then on the callback:
let code = client::read_callback(&server.authorization_server(), &params, &state)?;
let tokens = linking::exchange_code(&http, &server, &client, &code, &code_verifier).await?;
```

`Error::GrantInvalid` means the link is gone. `Error::ClientRejected` means the app must register again.

## Sign-in with OpenID Connect

`scryer_media_auth::oidc` signs a person in at one provider. It reads discovery and the key set, checks the ID token, asks UserInfo when the ID token lacks something the caller needs, reads a groups claim, checks back-channel logout tokens and builds the logout address.

```rust,ignore
let provider = OidcProvider::new(settings)?;
let start = provider.start_sign_in(&http, callback, SignInOptions::default(), &OsRandom, now).await?;
// Keep `start.pending`, send the browser to `start.url`, then on the callback:
let sign_in = provider.finish_sign_in(&http, &params, &pending, needs, now).await?;
```

The identity is `issuer` plus `subject`. Who may sign in, and what a session is, is the caller's decision.

## Licence

GPL-3.0-only. See `LICENSE`.
