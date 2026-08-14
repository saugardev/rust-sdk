# Enterprise-Managed Authorization

rmcp supports the client side of MCP's stable
[Enterprise-Managed Authorization extension](https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization).
It presents an Identity Assertion JWT Authorization Grant (ID-JAG) to a pinned
MCP authorization server with the RFC 7523 JWT Bearer Grant and stores the
ordinary bearer access token returned by that server.

## Two authorization authorities

Enterprise-Managed Authorization involves two independent authorities:

| Authority | Responsibility | Who contacts it |
| --- | --- | --- |
| Enterprise IdP (for example Okta or Entra) | Authenticates the employee, applies enterprise policy, and issues a short-lived ID-JAG | Your `IdentityAssertionProvider` implementation |
| MCP authorization server | Validates the ID-JAG and issues an access token accepted by the MCP resource server | rmcp |

rmcp does not implement enterprise login, OpenID Connect, SAML, vendor APIs, or
the RFC 8693 exchange that obtains the ID-JAG. Those are deployment-specific and
remain in the host application. The SDK implements the interoperable second leg
only.

## Client setup

Enable `auth` and the streamable HTTP client:

```toml
[dependencies]
rmcp = { version = "3", features = ["auth", "transport-streamable-http-client-reqwest"] }
async-trait = "0.1"
```

Implement the asynchronous assertion provider. It receives the two values the
IdP must bind into a new ID-JAG: the configured authorization-server issuer as
`audience`, and the canonical MCP resource identifier as `resource`.

```rust ignore
use async_trait::async_trait;
use rmcp::transport::auth::{
    IdentityAssertionProvider, IdentityAssertionProviderError, SecretAssertion,
};

struct CorporateIdp;

#[async_trait]
impl IdentityAssertionProvider for CorporateIdp {
    async fn provide_assertion(
        &self,
        audience: &str,
        resource: &str,
    ) -> Result<SecretAssertion, IdentityAssertionProviderError> {
        let id_jag = obtain_fresh_id_jag_from_idp(audience, resource)
            .await
            .map_err(|_| IdentityAssertionProviderError::new("IdP exchange failed"))?;
        Ok(SecretAssertion::new(id_jag))
    }
}
```

Configure the MCP resource, authorization-server issuer, pre-registered
confidential client, optional scopes, and provider. `client_secret_post` is the
common choice, but the token endpoint authentication method is always explicit.

```rust ignore
use std::sync::Arc;
use rmcp::transport::auth::{
    IdentityAssertionClientAuthMethod, IdentityAssertionClientCredentials,
    IdentityAssertionConfig, OAuthState,
};

let server_url = "https://mcp.example.com/mcp";
let issuer = "https://authorization.example.com";

let credentials = IdentityAssertionClientCredentials::client_secret(
    "pre-registered-client-id",
    client_secret_from_secret_manager,
    IdentityAssertionClientAuthMethod::ClientSecretBasic,
);
let config = IdentityAssertionConfig::new(
    server_url,
    issuer,
    credentials,
    Arc::new(CorporateIdp),
)
.with_scopes(vec!["notes:read".to_string()]);

let mut oauth = OAuthState::new(server_url, None).await?;
oauth.authenticate_identity_assertion(config).await?;
let manager = oauth.into_authorization_manager().expect("authorized state");
```

Pass that manager to the existing `AuthClient` and streamable HTTP transport in
the same way as any other rmcp OAuth flow. Access tokens are cached until their
expiry. Expiry or a resource-server 401 performs another exchange with a fresh
ID-JAG. A 403 `insufficient_scope` challenge unions the challenged scopes with
the configured set before a fresh exchange. ID-JAG exchanges never use refresh
tokens.

## Security invariants

- The authorization-server issuer is explicit application configuration.
- RFC 8414 metadata is fetched directly from that issuer. Protected-resource
  metadata and `WWW-Authenticate` never select the authorization server.
- The metadata `issuer` must match the configured string character for
  character, including a trailing slash.
- The token endpoint must remain on the configured issuer's origin. Token
  requests do not follow redirects.
- All metadata and endpoint validation completes before the assertion provider
  runs, so an ID-JAG or client secret cannot be sent to an unvalidated endpoint.
- rmcp treats each ID-JAG as opaque, requests a fresh one for every exchange,
  and never caches or decodes it.
- ID-JAGs, access tokens, and client secrets have redacted `Debug` paths and are
  not included in SDK-generated errors or logs.
- Only an ordinary Bearer access token is accepted. A token response containing
  a refresh token is rejected; continuing access always requires a fresh
  enterprise policy decision through a new ID-JAG.
- Concurrent expiry, 401, and scope-upgrade recovery is serialized by
  `AuthClient`, avoiding duplicate exchanges.

HTTP is accepted only for loopback development. Production MCP resources,
issuers, and token endpoints must use HTTPS.

Because a pre-built `reqwest::Client` cannot have its redirect policy replaced,
the `OAuthState::new(server_url, Some(client))` path is rejected for this flow.
Use the default client, or implement `OAuthHttpClient`, honor
`OAuthHttpRedirectPolicy::Stop`, and construct the state with
`OAuthState::new_with_oauth_http_client` when custom networking is required.

The stable extension does not mandate an MCP initialize capability declaration,
so authorization behavior is not coupled to the generic extension-capability
map. `EXTENSION_ENTERPRISE_MANAGED_AUTHORIZATION` is available for deployments
that separately negotiate extension identifiers.

## Runnable example

The example starts separate in-process mock enterprise IdP and authorization
server origins. The callback performs an RFC 8693-shaped simulated IdP leg;
rmcp performs only the MCP authorization-server leg:

```bash
cargo run -p mcp-client-examples --example clients_identity_assertion
```

The fake ID-JAG is intentionally opaque instead of cryptographically signed.
Production IdP and authorization-server implementations must use established
JWT and cryptographic libraries and perform the validation required by the
stable extension.

## Scope boundary

This support is client-side. It does not make rmcp an OAuth authorization
server and does not add ID-JAG signature, claim, or replay validation to MCP
resource servers. Such server-side support requires a separate authorization
server design and application-provided verifier.
