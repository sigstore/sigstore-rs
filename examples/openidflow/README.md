# Open ID Connect Flow for Fulcio Signing Certificates

This is an example of the fulcio OpenID connect flow.

The general idea is to return an access_token and the email via a scope.

Both values can then be made to form a POST request to fulcio for a software
signing certificate

`cargo run --example openidconnect --all-features`

The implementation contains a `redirect_listener` function that will create
a local listening server to incept the ID token and scopes returned from
sigstores OIDC service. However should you prefer, you can implement your
own redirect service and simply pass along the required values:

* client: CoreClient,
* nonce: Nonce,
* pkce_verifier: PkceCodeVerifier

## What the example does

1. It opens `https://oauth2.sigstore.dev/auth` in your browser, using the public
   client ID `sigstore`, and prints the URL in case the browser does not open.
2. It starts a listener on `127.0.0.1:8080` and uses `http://localhost:8080` as the
   redirect URL, so that port must be free.
3. After you sign in, it prints three lines and exits:
   * `Email`: the email address from the ID token.
   * `Access Token`: the `at_hash` claim from the ID token, which is a hash of
     the access token. It is not the access token itself.
   * `id_token`: the full OpenID Connect ID token, as a JWT.

The example does not write anything to disk. If you want to keep the ID token,
copy it from the output.

## What to do with the result

The ID token is the credential Fulcio needs to issue a signing certificate.
`sigstore::fulcio::TokenProvider` returns an ID token together with the value
of the challenge claim to sign (for the default Sigstore issuer, the email).
Library users normally do not copy the token by hand:
`TokenProvider::Oauth(OauthTokenProvider)` runs this same flow and returns both
values (see `src/fulcio/oauth.rs`).

The `sign` and `verify` examples under `examples/cosign` are key based. They use
a key pair made with `cosign generate-key-pair` and do not read the output of
this example.
