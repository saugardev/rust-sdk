//! Client support for MCP Enterprise-Managed Authorization.
//!
//! This module implements only the MCP authorization-server leg of the flow.
//! The caller obtains a fresh Identity Assertion JWT Authorization Grant
//! (ID-JAG) from its enterprise identity provider and returns it through
//! [`IdentityAssertionProvider`]. The SDK treats that assertion as opaque.

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use base64::{Engine, prelude::BASE64_STANDARD};
use oauth2::TokenResponse;
use reqwest::{StatusCode, Url, header::AUTHORIZATION};
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};

use super::{
    AuthError, AuthorizationManager, AuthorizationMetadata, BasicTokenType,
    OAuthHttpRedirectPolicy, OAuthHttpRequest, OAuthState, OAuthTokenResponse, StoredCredentials,
};

/// RFC 7523 JWT Bearer Grant type used to present an ID-JAG.
pub const JWT_BEARER_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// Authorization-server metadata profile identifier for an ID-JAG grant.
pub const ID_JAG_GRANT_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:id-jag";

/// An opaque Identity Assertion JWT Authorization Grant.
///
/// The client deliberately does not decode or validate this value. Validation
/// belongs to the configured MCP authorization server. The wrapper's `Debug`
/// implementation is always redacted, and it does not implement `Clone` or
/// `Display` to reduce accidental retention or disclosure.
pub struct SecretAssertion(Box<str>);

impl SecretAssertion {
    pub fn new(assertion: impl Into<String>) -> Self {
        Self(assertion.into().into_boxed_str())
    }

    fn secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretAssertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretAssertion([REDACTED])")
    }
}

/// Error returned while obtaining an ID-JAG from the caller's enterprise IdP.
///
/// rmcp intentionally does not embed this error in its own formatted errors:
/// an IdP adapter can have sensitive context, while callers only need to know
/// that assertion acquisition failed at this layer.
#[derive(Error)]
#[error("{message}")]
pub struct IdentityAssertionProviderError {
    message: String,
}

impl IdentityAssertionProviderError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Debug for IdentityAssertionProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityAssertionProviderError([REDACTED])")
    }
}

/// Supplies a fresh ID-JAG for one token exchange.
///
/// `audience` is the pinned MCP authorization-server issuer. `resource` is
/// the canonical MCP resource identifier. Implementations normally perform
/// deployment-specific IdP work (for example an RFC 8693 token exchange).
#[async_trait]
pub trait IdentityAssertionProvider: Send + Sync {
    async fn provide_assertion(
        &self,
        audience: &str,
        resource: &str,
    ) -> Result<SecretAssertion, IdentityAssertionProviderError>;
}

/// Confidential-client authentication for the ID-JAG token exchange.
///
/// The enum is non-exhaustive so `private_key_jwt` can be added later without
/// changing [`IdentityAssertionConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityAssertionClientAuthMethod {
    ClientSecretBasic,
    ClientSecretPost,
}

impl IdentityAssertionClientAuthMethod {
    fn metadata_name(self) -> &'static str {
        match self {
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
        }
    }
}

/// Pre-registered confidential-client credentials for an ID-JAG exchange.
///
/// This enum is non-exhaustive so `private_key_jwt` can be added without
/// changing [`IdentityAssertionConfig`] or its constructor.
#[non_exhaustive]
pub enum IdentityAssertionClientCredentials {
    ClientSecret {
        client_id: String,
        client_secret: String,
        token_endpoint_auth_method: IdentityAssertionClientAuthMethod,
    },
}

impl IdentityAssertionClientCredentials {
    pub fn client_secret(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        token_endpoint_auth_method: IdentityAssertionClientAuthMethod,
    ) -> Self {
        Self::ClientSecret {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            token_endpoint_auth_method,
        }
    }

    fn client_id(&self) -> &str {
        match self {
            Self::ClientSecret { client_id, .. } => client_id,
        }
    }

    fn client_secret_value(&self) -> &str {
        match self {
            Self::ClientSecret { client_secret, .. } => client_secret,
        }
    }

    fn auth_method(&self) -> IdentityAssertionClientAuthMethod {
        match self {
            Self::ClientSecret {
                token_endpoint_auth_method,
                ..
            } => *token_endpoint_auth_method,
        }
    }
}

impl fmt::Debug for IdentityAssertionClientCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientSecret {
                client_id,
                token_endpoint_auth_method,
                ..
            } => f
                .debug_struct("ClientSecret")
                .field("client_id", client_id)
                .field("client_secret", &"[REDACTED]")
                .field("token_endpoint_auth_method", token_endpoint_auth_method)
                .finish(),
        }
    }
}

/// Configuration for the client side of Enterprise-Managed Authorization.
///
/// The authorization-server issuer and MCP resource are caller configuration;
/// neither is selected by the resource server. The client ID and secret must
/// identify a pre-registered confidential client.
pub struct IdentityAssertionConfig {
    resource: String,
    issuer: String,
    credentials: IdentityAssertionClientCredentials,
    scopes: Vec<String>,
    assertion_provider: Arc<dyn IdentityAssertionProvider>,
}

impl IdentityAssertionConfig {
    pub fn new(
        resource: impl Into<String>,
        issuer: impl Into<String>,
        credentials: IdentityAssertionClientCredentials,
        assertion_provider: Arc<dyn IdentityAssertionProvider>,
    ) -> Self {
        Self {
            resource: resource.into(),
            issuer: issuer.into(),
            credentials,
            scopes: Vec::new(),
            assertion_provider,
        }
    }

    pub fn with_scopes(mut self, scopes: Vec<String>) -> Self {
        self.scopes = AuthorizationManager::dedup_scopes(scopes);
        self
    }
}

impl fmt::Debug for IdentityAssertionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityAssertionConfig")
            .field("resource", &self.resource)
            .field("issuer", &self.issuer)
            .field("credentials", &self.credentials)
            .field("scopes", &self.scopes)
            .field("assertion_provider", &"<callback>")
            .finish()
    }
}

pub(super) struct IdentityAssertionFlow {
    config: IdentityAssertionConfig,
    token_endpoint: Url,
    requested_scopes: RwLock<Vec<String>>,
    exchange_lock: Mutex<()>,
    exchange_generation: AtomicU64,
}

#[derive(Debug, Deserialize)]
struct TokenEndpointError {
    error: Option<String>,
}

impl AuthorizationManager {
    pub(super) fn identity_assertion_client_id(&self) -> Option<&str> {
        self.identity_assertion
            .as_ref()
            .map(|flow| flow.config.credentials.client_id())
    }

    /// Configure and perform the initial ID-JAG exchange.
    ///
    /// Authorization-server metadata is fetched directly from the configured
    /// issuer and validated before the assertion provider is invoked.
    pub async fn authenticate_identity_assertion(
        &mut self,
        config: IdentityAssertionConfig,
    ) -> Result<OAuthTokenResponse, AuthError> {
        self.configure_identity_assertion(config).await?;
        self.exchange_identity_assertion().await
    }

    async fn configure_identity_assertion(
        &mut self,
        mut config: IdentityAssertionConfig,
    ) -> Result<(), AuthError> {
        if self.refresh_redirect_policy != OAuthHttpRedirectPolicy::Stop {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "identity assertion authorization requires an OAuth HTTP client that stops redirects"
                    .to_string(),
            ));
        }
        self.validate_identity_assertion_config(&config)?;

        // RFC 8707 resource indicators are absolute URI strings without a
        // fragment. `Url` supplies the same scheme/host canonicalization used
        // by the other SDKs while retaining path and query components.
        config.resource = Url::parse(&config.resource)
            .expect("resource URL was validated above")
            .to_string();

        let issuer_url = Url::parse(&config.issuer).map_err(|_| {
            AuthError::IdentityAssertionAuthorizationFailed(
                "configured issuer is not a valid URL".to_string(),
            )
        })?;

        let metadata = self
            .try_discover_oauth_server(&issuer_url, Some(&config.issuer))
            .await?
            .ok_or_else(|| {
                AuthError::IdentityAssertionAuthorizationFailed(
                    "no authorization-server metadata found at the configured issuer".to_string(),
                )
            })?;

        Self::validate_identity_assertion_metadata(&config, &issuer_url, &metadata)?;
        let token_endpoint = Url::parse(&metadata.token_endpoint).map_err(|_| {
            AuthError::IdentityAssertionAuthorizationFailed(
                "authorization-server metadata contains an invalid token endpoint".to_string(),
            )
        })?;

        // StoredCredentials does not yet carry an independently validated MCP
        // resource binding. Never let a token from another auth strategy,
        // issuer, client, or resource survive the switch into this flow.
        self.credential_store.clear().await?;
        *self.current_scopes.write().await = config.scopes.clone();
        self.metadata = Some(metadata);
        self.identity_assertion = Some(IdentityAssertionFlow {
            requested_scopes: RwLock::new(config.scopes.clone()),
            config,
            token_endpoint,
            exchange_lock: Mutex::new(()),
            exchange_generation: AtomicU64::new(0),
        });
        Ok(())
    }

    fn validate_identity_assertion_config(
        &self,
        config: &IdentityAssertionConfig,
    ) -> Result<(), AuthError> {
        if config.issuer.is_empty() {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "configured issuer is required".to_string(),
            ));
        }
        if config.resource.is_empty() {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "MCP resource identifier is required".to_string(),
            ));
        }
        if config.credentials.client_id().is_empty() {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "pre-registered client ID is required".to_string(),
            ));
        }
        if config.credentials.client_secret_value().is_empty() {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "client secret is required for a confidential client".to_string(),
            ));
        }

        let issuer = Url::parse(&config.issuer).map_err(|_| {
            AuthError::IdentityAssertionAuthorizationFailed(
                "configured issuer is not a valid URL".to_string(),
            )
        })?;
        if issuer.query().is_some()
            || issuer.fragment().is_some()
            || !issuer.username().is_empty()
            || issuer.password().is_some()
        {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "configured issuer must not contain userinfo, query, or fragment components"
                    .to_string(),
            ));
        }
        if !Self::is_secure_identity_assertion_url(&issuer) {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "configured issuer must use HTTPS (HTTP is allowed only for loopback testing)"
                    .to_string(),
            ));
        }

        let resource = Url::parse(&config.resource).map_err(|_| {
            AuthError::IdentityAssertionAuthorizationFailed(
                "MCP resource identifier is not a valid URL".to_string(),
            )
        })?;
        if resource.fragment().is_some()
            || !resource.username().is_empty()
            || resource.password().is_some()
        {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "MCP resource identifier must not contain userinfo or a fragment".to_string(),
            ));
        }
        if !Self::is_secure_identity_assertion_url(&resource) {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "MCP resource identifier must use HTTPS (HTTP is allowed only for loopback testing)"
                    .to_string(),
            ));
        }
        if !Self::is_resource_identifier_valid(&self.base_url, &resource) {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "MCP resource identifier does not identify the configured MCP server".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_identity_assertion_metadata(
        config: &IdentityAssertionConfig,
        issuer_url: &Url,
        metadata: &AuthorizationMetadata,
    ) -> Result<(), AuthError> {
        let received_issuer = metadata.issuer.as_deref().ok_or_else(|| {
            AuthError::IdentityAssertionAuthorizationFailed(
                "authorization-server metadata is missing its issuer".to_string(),
            )
        })?;
        if received_issuer != config.issuer {
            return Err(AuthError::AuthorizationServerMismatch {
                expected_issuer: config.issuer.clone(),
                received_issuer: received_issuer.to_string(),
            });
        }

        let token_endpoint = Url::parse(&metadata.token_endpoint).map_err(|_| {
            AuthError::IdentityAssertionAuthorizationFailed(
                "authorization-server metadata contains an invalid token endpoint".to_string(),
            )
        })?;
        if token_endpoint.fragment().is_some()
            || !token_endpoint.username().is_empty()
            || token_endpoint.password().is_some()
        {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "token endpoint must not contain userinfo or a fragment".to_string(),
            ));
        }
        if !Self::is_same_origin(issuer_url, &token_endpoint) {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "token endpoint is not on the configured issuer origin".to_string(),
            ));
        }
        if !Self::is_secure_identity_assertion_url(&token_endpoint) {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "token endpoint must use HTTPS (HTTP is allowed only for loopback testing)"
                    .to_string(),
            ));
        }

        if let Some(methods) = metadata
            .additional_fields
            .get("token_endpoint_auth_methods_supported")
        {
            let methods = methods
                .as_array()
                .filter(|methods| methods.iter().all(|method| method.as_str().is_some()));
            let methods = methods.ok_or_else(|| {
                AuthError::IdentityAssertionAuthorizationFailed(
                    "authorization-server metadata has malformed token endpoint authentication methods"
                        .to_string(),
                )
            })?;
            if !methods.iter().any(|method| {
                method.as_str() == Some(config.credentials.auth_method().metadata_name())
            }) {
                return Err(AuthError::IdentityAssertionAuthorizationFailed(format!(
                    "authorization server does not advertise {}",
                    config.credentials.auth_method().metadata_name()
                )));
            }
        }

        if let Some(grant_types) = metadata.additional_fields.get("grant_types_supported") {
            let grant_types = grant_types.as_array().filter(|grant_types| {
                grant_types
                    .iter()
                    .all(|grant_type| grant_type.as_str().is_some())
            });
            let grant_types = grant_types.ok_or_else(|| {
                AuthError::IdentityAssertionAuthorizationFailed(
                    "authorization-server metadata has malformed grant types".to_string(),
                )
            })?;
            if !grant_types
                .iter()
                .any(|grant| grant.as_str() == Some(JWT_BEARER_GRANT_TYPE))
            {
                return Err(AuthError::IdentityAssertionAuthorizationFailed(
                    "authorization server does not advertise the JWT Bearer Grant".to_string(),
                ));
            }
        }

        if let Some(profiles) = &metadata.authorization_grant_profiles_supported
            && !profiles
                .iter()
                .any(|profile| profile == ID_JAG_GRANT_PROFILE)
        {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "authorization server does not advertise the ID-JAG grant profile".to_string(),
            ));
        }

        Ok(())
    }

    fn is_secure_identity_assertion_url(url: &Url) -> bool {
        url.scheme() == "https"
            || (url.scheme() == "http"
                && url.host_str().is_some_and(Self::is_loopback_metadata_host))
    }

    pub(super) async fn exchange_identity_assertion(
        &self,
    ) -> Result<OAuthTokenResponse, AuthError> {
        let flow = self.identity_assertion.as_ref().ok_or_else(|| {
            AuthError::IdentityAssertionAuthorizationFailed(
                "identity assertion authorization is not configured".to_string(),
            )
        })?;

        // The manager is normally wrapped by AuthClient's mutex, but
        // AuthorizationManager and AuthorizedHttpClient are also public. This
        // generation check makes a concurrent wave share the first completed
        // exchange even when those lower-level APIs are used directly.
        let observed_generation = flow.exchange_generation.load(Ordering::Acquire);
        let _exchange_guard = flow.exchange_lock.lock().await;
        if flow.exchange_generation.load(Ordering::Acquire) != observed_generation
            && let Some(stored) = self.credential_store.load().await?
            && let Some(token) = stored.token_response
        {
            return Ok(token);
        }

        let requested_scopes = flow.requested_scopes.read().await.clone();

        // Every exchange asks the caller for a fresh assertion. Metadata and
        // endpoint validation happened before the flow was stored.
        let assertion = flow
            .config
            .assertion_provider
            .provide_assertion(&flow.config.issuer, &flow.config.resource)
            .await
            .map_err(|_| AuthError::IdentityAssertionProviderFailed)?;

        let body = {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            serializer.append_pair("grant_type", JWT_BEARER_GRANT_TYPE);
            serializer.append_pair("assertion", assertion.secret());
            serializer.append_pair("client_id", flow.config.credentials.client_id());
            serializer.append_pair("resource", &flow.config.resource);
            if !requested_scopes.is_empty() {
                serializer.append_pair("scope", &requested_scopes.join(" "));
            }
            if flow.config.credentials.auth_method()
                == IdentityAssertionClientAuthMethod::ClientSecretPost
            {
                serializer.append_pair(
                    "client_secret",
                    flow.config.credentials.client_secret_value(),
                );
            }
            serializer.finish().into_bytes()
        };

        let mut request = oauth2::http::Request::builder()
            .method("POST")
            .uri(flow.token_endpoint.as_str())
            .header("content-type", "application/x-www-form-urlencoded");
        if flow.config.credentials.auth_method()
            == IdentityAssertionClientAuthMethod::ClientSecretBasic
        {
            let client_id = percent_encode_form_component(flow.config.credentials.client_id());
            let client_secret =
                percent_encode_form_component(flow.config.credentials.client_secret_value());
            let credentials = BASE64_STANDARD.encode(format!("{client_id}:{client_secret}"));
            request = request.header(AUTHORIZATION, format!("Basic {credentials}"));
        }
        let request = request.body(body).map_err(|_| {
            AuthError::IdentityAssertionAuthorizationFailed(
                "could not build token exchange request".to_string(),
            )
        })?;

        let response = self
            .http_client
            .execute(OAuthHttpRequest::new(
                request,
                OAuthHttpRedirectPolicy::Stop,
            ))
            .await
            .map_err(|_| {
                AuthError::IdentityAssertionAuthorizationFailed(
                    "token exchange request failed".to_string(),
                )
            })?;

        if response.status() != StatusCode::OK {
            let error = serde_json::from_slice::<TokenEndpointError>(response.body())
                .ok()
                .and_then(|body| body.error)
                .filter(|value| {
                    !value.is_empty()
                        && value.len() <= 64
                        && !value.contains(flow.config.credentials.client_secret_value())
                        && !value.contains(assertion.secret())
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                })
                .unwrap_or_else(|| "unknown_error".to_string());
            return Err(AuthError::IdentityAssertionAuthorizationFailed(format!(
                "token endpoint returned HTTP {} ({error})",
                response.status()
            )));
        }

        let token =
            serde_json::from_slice::<OAuthTokenResponse>(response.body()).map_err(|_| {
                AuthError::IdentityAssertionAuthorizationFailed(
                    "token endpoint returned a malformed token response".to_string(),
                )
            })?;
        if token.token_type() != &BasicTokenType::Bearer {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "token endpoint did not return a bearer access token".to_string(),
            ));
        }
        if token.refresh_token().is_some() {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "token endpoint returned a refresh token for an ID-JAG exchange".to_string(),
            ));
        }

        let response_scopes = token.scopes().map(|scopes| {
            scopes
                .iter()
                .map(|scope| scope.as_ref().to_string())
                .collect()
        });
        let granted_scopes = Self::resolve_granted_scopes(
            response_scopes,
            &requested_scopes,
            &self.current_scopes.read().await,
        );
        *self.current_scopes.write().await = granted_scopes.clone();
        self.credential_store
            .save(StoredCredentials {
                client_id: flow.config.credentials.client_id().to_string(),
                token_response: Some(token.clone()),
                granted_scopes,
                token_received_at: Some(Self::now_epoch_secs()),
                issuer: Some(flow.config.issuer.clone()),
            })
            .await?;
        *self.scope_upgrade_attempts.write().await = 0;
        flow.exchange_generation.fetch_add(1, Ordering::Release);

        Ok(token)
    }

    pub(crate) async fn exchange_identity_assertion_for_scope(
        &self,
        required_scope: &str,
        rejected_token: Option<&str>,
    ) -> Result<String, AuthError> {
        let flow = self
            .identity_assertion
            .as_ref()
            .ok_or(AuthError::AuthorizationRequired)?;

        // A concurrent request may already have completed the same upgrade
        // while this request waited for AuthClient's manager lock.
        if let Some(rejected_token) = rejected_token
            && let Some(stored) = self.credential_store.load().await?
            && let Some(token) = stored.token_response.as_ref()
            && token.access_token().secret() != rejected_token
            && required_scope.split_whitespace().all(|required| {
                stored
                    .granted_scopes
                    .iter()
                    .any(|granted| granted == required)
            })
        {
            return Ok(token.access_token().secret().to_string());
        }

        if !self.can_attempt_scope_upgrade().await {
            return Err(AuthError::InvalidScope(
                "scope upgrade is disabled or its retry limit was reached".to_string(),
            ));
        }

        *self.scope_upgrade_attempts.write().await += 1;
        let current = flow.requested_scopes.read().await.clone();
        *flow.requested_scopes.write().await = Self::compute_scope_union(&current, required_scope);

        self.exchange_identity_assertion()
            .await
            .map(|token| token.access_token().secret().to_string())
    }
}

impl OAuthState {
    /// Authenticate using MCP Enterprise-Managed Authorization.
    ///
    /// This is a non-interactive transition from `Unauthorized` to
    /// `Authorized`. It performs pinned authorization-server discovery and one
    /// ID-JAG exchange. The retained configuration is then used for expiry,
    /// 401 recovery, and supported scope upgrades.
    pub async fn authenticate_identity_assertion(
        &mut self,
        config: IdentityAssertionConfig,
    ) -> Result<(), AuthError> {
        if !matches!(self, OAuthState::Unauthorized(_)) {
            return Err(AuthError::IdentityAssertionAuthorizationFailed(
                "identity assertion flow requires Unauthorized state".to_string(),
            ));
        }
        let placeholder = self.placeholder_state().await?;
        let OAuthState::Unauthorized(mut manager) = std::mem::replace(self, placeholder) else {
            unreachable!("state was checked above")
        };

        match manager.authenticate_identity_assertion(config).await {
            Ok(_) => {
                *self = OAuthState::Authorized(manager);
                Ok(())
            }
            Err(error) => {
                *self = OAuthState::Unauthorized(manager);
                Err(error)
            }
        }
    }
}

fn percent_encode_form_component(value: &str) -> String {
    use std::fmt::Write;

    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            write!(&mut encoded, "%{byte:02X}").expect("writing to String cannot fail");
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, VecDeque},
        sync::{Arc, Mutex as StdMutex},
    };

    use oauth2::{HttpResponse, TokenResponse};

    use super::*;
    use crate::transport::auth::{
        AuthClient, OAuthHttpClient, OAuthHttpClientFuture, OAuthHttpRequest,
    };

    const RESOURCE: &str = "https://mcp.example.com/mcp";
    const ISSUER: &str = "https://auth.example.com";
    const CLIENT_ID: &str = "test-client";
    const CLIENT_SECRET: &str = "test-client-secret";
    const ASSERTION: &str = "header.payload.signature";

    #[derive(Clone, Debug)]
    struct RecordedRequest {
        method: String,
        uri: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
        redirect_policy: OAuthHttpRedirectPolicy,
    }

    #[derive(Clone, Default)]
    struct RecordingHttpClient {
        requests: Arc<StdMutex<Vec<RecordedRequest>>>,
        responses: Arc<StdMutex<VecDeque<HttpResponse>>>,
    }

    impl RecordingHttpClient {
        fn with_responses(responses: Vec<HttpResponse>) -> Self {
            Self {
                responses: Arc::new(StdMutex::new(responses.into())),
                ..Self::default()
            }
        }

        fn requests(&self) -> Vec<RecordedRequest> {
            self.requests.lock().expect("request lock").clone()
        }
    }

    impl OAuthHttpClient for RecordingHttpClient {
        fn execute(&self, request: OAuthHttpRequest) -> OAuthHttpClientFuture<'_> {
            let headers = request
                .request
                .headers()
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_string(),
                        value.to_str().expect("ASCII test header").to_string(),
                    )
                })
                .collect();
            self.requests
                .lock()
                .expect("request lock")
                .push(RecordedRequest {
                    method: request.request.method().to_string(),
                    uri: request.request.uri().to_string(),
                    headers,
                    body: request.request.body().clone(),
                    redirect_policy: request.redirect_policy,
                });
            let response = self.responses.lock().expect("response lock").pop_front();
            Box::pin(async move { response.ok_or_else(|| "missing mock response".into()) })
        }
    }

    #[derive(Default)]
    struct RecordingProvider {
        assertions: StdMutex<VecDeque<String>>,
        calls: StdMutex<Vec<(String, String)>>,
    }

    impl RecordingProvider {
        fn new(assertions: impl IntoIterator<Item = &'static str>) -> Self {
            Self {
                assertions: StdMutex::new(
                    assertions
                        .into_iter()
                        .map(str::to_string)
                        .collect::<VecDeque<_>>(),
                ),
                calls: StdMutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, String)> {
            self.calls.lock().expect("provider call lock").clone()
        }
    }

    #[async_trait]
    impl IdentityAssertionProvider for RecordingProvider {
        async fn provide_assertion(
            &self,
            audience: &str,
            resource: &str,
        ) -> Result<SecretAssertion, IdentityAssertionProviderError> {
            self.calls
                .lock()
                .expect("provider call lock")
                .push((audience.to_string(), resource.to_string()));
            self.assertions
                .lock()
                .expect("assertion lock")
                .pop_front()
                .map(SecretAssertion::new)
                .ok_or_else(|| IdentityAssertionProviderError::new("no assertion configured"))
        }
    }

    fn response(status: u16, body: impl Into<Vec<u8>>) -> HttpResponse {
        oauth2::http::Response::builder()
            .status(status)
            .body(body.into())
            .expect("mock response")
    }

    fn json_response(status: u16, body: serde_json::Value) -> HttpResponse {
        response(
            status,
            serde_json::to_vec(&body).expect("serialize response"),
        )
    }

    fn metadata(issuer: &str, token_endpoint: &str, auth_methods: &[&str]) -> HttpResponse {
        json_response(
            200,
            serde_json::json!({
                "issuer": issuer,
                "token_endpoint": token_endpoint,
                "grant_types_supported": [JWT_BEARER_GRANT_TYPE],
                "authorization_grant_profiles_supported": [ID_JAG_GRANT_PROFILE],
                "token_endpoint_auth_methods_supported": auth_methods,
            }),
        )
    }

    fn token(access_token: &str, expires_in: u64) -> HttpResponse {
        json_response(
            200,
            serde_json::json!({
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": expires_in,
                "scope": "mcp files:read",
            }),
        )
    }

    fn config(provider: Arc<RecordingProvider>) -> IdentityAssertionConfig {
        IdentityAssertionConfig::new(
            RESOURCE,
            ISSUER,
            IdentityAssertionClientCredentials::client_secret(
                CLIENT_ID,
                CLIENT_SECRET,
                IdentityAssertionClientAuthMethod::ClientSecretPost,
            ),
            provider,
        )
        .with_scopes(vec!["mcp".to_string(), "files:read".to_string()])
    }

    async fn manager_with(client: RecordingHttpClient) -> AuthorizationManager {
        AuthorizationManager::new_with_oauth_http_client(RESOURCE, Arc::new(client))
            .await
            .expect("manager")
    }

    fn form(request: &RecordedRequest) -> Vec<(String, String)> {
        url::form_urlencoded::parse(&request.body)
            .into_owned()
            .collect()
    }

    #[tokio::test]
    async fn sends_exact_jwt_bearer_form_with_client_secret_post() {
        let http = RecordingHttpClient::with_responses(vec![
            metadata(ISSUER, &format!("{ISSUER}/token"), &["client_secret_post"]),
            token("access-token", 3600),
        ]);
        let provider = Arc::new(RecordingProvider::new([ASSERTION]));
        let mut manager = manager_with(http.clone()).await;

        let result = manager
            .authenticate_identity_assertion(config(provider.clone()))
            .await
            .expect("exchange succeeds");

        assert_eq!(result.access_token().secret(), "access-token");
        assert!(!format!("{result:?}").contains("access-token"));
        assert_eq!(
            provider.calls(),
            vec![(ISSUER.to_string(), RESOURCE.to_string())]
        );
        let requests = http.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].method, "GET");
        assert_eq!(
            requests[0].uri,
            format!("{ISSUER}/.well-known/oauth-authorization-server")
        );
        assert!(!requests[0].uri.contains("mcp.example.com"));

        let request = &requests[1];
        assert_eq!(request.method, "POST");
        assert_eq!(request.uri, format!("{ISSUER}/token"));
        assert_eq!(request.redirect_policy, OAuthHttpRedirectPolicy::Stop);
        assert_eq!(
            request.headers.get("content-type").map(String::as_str),
            Some("application/x-www-form-urlencoded")
        );
        assert!(!request.headers.contains_key("authorization"));
        assert_eq!(
            form(request),
            vec![
                ("grant_type".to_string(), JWT_BEARER_GRANT_TYPE.to_string()),
                ("assertion".to_string(), ASSERTION.to_string()),
                ("client_id".to_string(), CLIENT_ID.to_string()),
                ("resource".to_string(), RESOURCE.to_string()),
                ("scope".to_string(), "mcp files:read".to_string()),
                ("client_secret".to_string(), CLIENT_SECRET.to_string()),
            ]
        );

        assert_eq!(manager.get_access_token().await.unwrap(), "access-token");
        assert_eq!(http.requests().len(), 2, "valid access token is cached");
        assert_eq!(provider.calls().len(), 1);
    }

    #[tokio::test]
    async fn client_secret_basic_uses_rfc6749_encoding_and_omits_body_secret() {
        let http = RecordingHttpClient::with_responses(vec![
            metadata(ISSUER, &format!("{ISSUER}/token"), &["client_secret_basic"]),
            token("access-token", 3600),
        ]);
        let provider = Arc::new(RecordingProvider::new([ASSERTION]));
        let mut manager = manager_with(http.clone()).await;
        let credentials = IdentityAssertionClientCredentials::client_secret(
            "client id",
            "s:ecret %",
            IdentityAssertionClientAuthMethod::ClientSecretBasic,
        );
        let config = IdentityAssertionConfig::new(RESOURCE, ISSUER, credentials, provider);

        manager
            .authenticate_identity_assertion(config)
            .await
            .expect("exchange succeeds");

        let requests = http.requests();
        let request = &requests[1];
        let encoded = request
            .headers
            .get("authorization")
            .expect("basic authorization")
            .strip_prefix("Basic ")
            .expect("Basic scheme");
        let decoded = String::from_utf8(BASE64_STANDARD.decode(encoded).unwrap()).unwrap();
        assert_eq!(decoded, "client%20id:s%3Aecret%20%25");
        assert!(!form(request).iter().any(|(key, _)| key == "client_secret"));
        assert!(
            form(request)
                .iter()
                .any(|(key, value)| { key == "client_id" && value == "client id" })
        );
    }

    #[tokio::test]
    async fn exact_issuer_mismatch_stops_before_assertion_callback() {
        let http = RecordingHttpClient::with_responses(vec![metadata(
            "https://auth.example.com/",
            &format!("{ISSUER}/token"),
            &["client_secret_post"],
        )]);
        let provider = Arc::new(RecordingProvider::new([ASSERTION]));
        let mut manager = manager_with(http.clone()).await;

        let error = manager
            .authenticate_identity_assertion(config(provider.clone()))
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            AuthError::AuthorizationServerMismatch { .. }
        ));
        assert!(provider.calls().is_empty());
        assert_eq!(http.requests().len(), 1);
    }

    #[tokio::test]
    async fn cross_origin_token_endpoint_stops_before_assertion_callback() {
        let http = RecordingHttpClient::with_responses(vec![metadata(
            ISSUER,
            "https://attacker.example/token",
            &["client_secret_post"],
        )]);
        let provider = Arc::new(RecordingProvider::new([ASSERTION]));
        let mut manager = manager_with(http.clone()).await;

        let error = manager
            .authenticate_identity_assertion(config(provider.clone()))
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("not on the configured issuer origin")
        );
        assert!(provider.calls().is_empty());
        assert_eq!(http.requests().len(), 1);
    }

    #[tokio::test]
    async fn malformed_metadata_stops_before_assertion_callback() {
        let http = RecordingHttpClient::with_responses(vec![
            response(200, b"not-json".to_vec()),
            response(200, b"still-not-json".to_vec()),
        ]);
        let provider = Arc::new(RecordingProvider::new([ASSERTION]));
        let mut manager = manager_with(http.clone()).await;

        let error = manager
            .authenticate_identity_assertion(config(provider.clone()))
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("no authorization-server metadata")
        );
        assert!(provider.calls().is_empty());
        assert_eq!(http.requests().len(), 2);
        assert!(
            http.requests()
                .iter()
                .all(|request| request.uri.starts_with(ISSUER))
        );
    }

    #[tokio::test]
    async fn insecure_configuration_stops_before_metadata_or_assertion() {
        let cases = [
            (
                "http://mcp.example.com/mcp",
                "http://mcp.example.com/mcp",
                ISSUER,
                "resource identifier must use HTTPS",
            ),
            (
                RESOURCE,
                "https://user@mcp.example.com/mcp",
                ISSUER,
                "must not contain userinfo",
            ),
            (
                RESOURCE,
                RESOURCE,
                "http://auth.example.com",
                "configured issuer must use HTTPS",
            ),
        ];

        for (server_url, resource, issuer, expected_error) in cases {
            let http = RecordingHttpClient::default();
            let provider = Arc::new(RecordingProvider::new([ASSERTION]));
            let credentials = IdentityAssertionClientCredentials::client_secret(
                CLIENT_ID,
                CLIENT_SECRET,
                IdentityAssertionClientAuthMethod::ClientSecretPost,
            );
            let config =
                IdentityAssertionConfig::new(resource, issuer, credentials, provider.clone());
            let mut manager = AuthorizationManager::new_with_oauth_http_client(
                server_url,
                Arc::new(http.clone()),
            )
            .await
            .unwrap();

            let error = manager
                .authenticate_identity_assertion(config)
                .await
                .unwrap_err();

            assert!(
                error.to_string().contains(expected_error),
                "unexpected error: {error}"
            );
            assert!(provider.calls().is_empty());
            assert!(http.requests().is_empty());
        }
    }

    #[tokio::test]
    async fn advertised_incompatible_metadata_stops_before_assertion_callback() {
        let cases = [
            (
                serde_json::json!({
                    "issuer": ISSUER,
                    "token_endpoint": format!("{ISSUER}/token"),
                    "grant_types_supported": [JWT_BEARER_GRANT_TYPE],
                    "authorization_grant_profiles_supported": [ID_JAG_GRANT_PROFILE],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                }),
                "does not advertise client_secret_post",
            ),
            (
                serde_json::json!({
                    "issuer": ISSUER,
                    "token_endpoint": format!("{ISSUER}/token"),
                    "grant_types_supported": ["authorization_code"],
                    "authorization_grant_profiles_supported": [ID_JAG_GRANT_PROFILE],
                    "token_endpoint_auth_methods_supported": ["client_secret_post"],
                }),
                "does not advertise the JWT Bearer Grant",
            ),
            (
                serde_json::json!({
                    "issuer": ISSUER,
                    "token_endpoint": format!("{ISSUER}/token"),
                    "grant_types_supported": [JWT_BEARER_GRANT_TYPE],
                    "authorization_grant_profiles_supported": ["another-profile"],
                    "token_endpoint_auth_methods_supported": ["client_secret_post"],
                }),
                "does not advertise the ID-JAG grant profile",
            ),
            (
                serde_json::json!({
                    "issuer": ISSUER,
                    "token_endpoint": format!("{ISSUER}/token"),
                    "grant_types_supported": [JWT_BEARER_GRANT_TYPE],
                    "authorization_grant_profiles_supported": [ID_JAG_GRANT_PROFILE],
                    "token_endpoint_auth_methods_supported": "client_secret_post",
                }),
                "malformed token endpoint authentication methods",
            ),
            (
                serde_json::json!({
                    "issuer": ISSUER,
                    "token_endpoint": format!("{ISSUER}/token"),
                    "grant_types_supported": JWT_BEARER_GRANT_TYPE,
                    "authorization_grant_profiles_supported": [ID_JAG_GRANT_PROFILE],
                    "token_endpoint_auth_methods_supported": ["client_secret_post"],
                }),
                "malformed grant types",
            ),
        ];

        for (metadata, expected_error) in cases {
            let http = RecordingHttpClient::with_responses(vec![json_response(200, metadata)]);
            let provider = Arc::new(RecordingProvider::new([ASSERTION]));
            let mut manager = manager_with(http.clone()).await;

            let error = manager
                .authenticate_identity_assertion(config(provider.clone()))
                .await
                .unwrap_err();

            assert!(
                error.to_string().contains(expected_error),
                "unexpected error: {error}"
            );
            assert!(provider.calls().is_empty());
            assert_eq!(http.requests().len(), 1);
        }
    }

    #[tokio::test]
    async fn expiry_requests_one_fresh_assertion_under_concurrency() {
        let http = RecordingHttpClient::with_responses(vec![
            metadata(ISSUER, &format!("{ISSUER}/token"), &["client_secret_post"]),
            token("expired-token", 0),
            token("replacement-token", 3600),
        ]);
        let provider = Arc::new(RecordingProvider::new(["assertion-1", "assertion-2"]));
        let mut manager = manager_with(http.clone()).await;
        manager
            .authenticate_identity_assertion(config(provider.clone()))
            .await
            .expect("initial exchange");
        let manager = Arc::new(manager);

        let mut tasks = Vec::new();
        for _ in 0..32 {
            let manager = manager.clone();
            tasks.push(tokio::spawn(
                async move { manager.get_access_token().await },
            ));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap().unwrap(), "replacement-token");
        }

        assert_eq!(provider.calls().len(), 2);
        assert_eq!(
            http.requests()
                .iter()
                .filter(|request| request.method == "POST")
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn refresh_token_response_is_rejected() {
        let http = RecordingHttpClient::with_responses(vec![
            metadata(ISSUER, &format!("{ISSUER}/token"), &["client_secret_post"]),
            json_response(
                200,
                serde_json::json!({
                    "access_token": "access-token",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": "must-not-be-retained",
                }),
            ),
        ]);
        let provider = Arc::new(RecordingProvider::new([ASSERTION]));
        let mut manager = manager_with(http).await;

        let error = manager
            .authenticate_identity_assertion(config(provider))
            .await
            .unwrap_err();

        assert!(error.to_string().contains("returned a refresh token"));
        assert!(matches!(
            manager.get_access_token().await,
            Err(AuthError::AuthorizationRequired)
        ));
    }

    #[tokio::test]
    async fn non_bearer_token_response_is_rejected() {
        let http = RecordingHttpClient::with_responses(vec![
            metadata(ISSUER, &format!("{ISSUER}/token"), &["client_secret_post"]),
            json_response(
                200,
                serde_json::json!({
                    "access_token": "mac-access-token",
                    "token_type": "MAC",
                    "expires_in": 3600,
                }),
            ),
        ]);
        let provider = Arc::new(RecordingProvider::new([ASSERTION]));
        let mut manager = manager_with(http).await;

        let error = manager
            .authenticate_identity_assertion(config(provider))
            .await
            .unwrap_err();

        assert!(error.to_string().contains("bearer access token"));
        assert!(matches!(
            manager.get_access_token().await,
            Err(AuthError::AuthorizationRequired)
        ));
    }

    #[tokio::test]
    async fn formatted_errors_and_debug_output_redact_secrets() {
        let secret_in_error = "header.payload.secret-assertion";
        let client_secret = "client-super-secret";
        let http = RecordingHttpClient::with_responses(vec![
            metadata(ISSUER, &format!("{ISSUER}/token"), &["client_secret_post"]),
            json_response(
                400,
                serde_json::json!({
                    "error": "invalid_grant",
                    "error_description": format!("rejected {secret_in_error} {client_secret}"),
                }),
            ),
        ]);
        let provider = Arc::new(RecordingProvider::new([secret_in_error]));
        let config = IdentityAssertionConfig::new(
            RESOURCE,
            ISSUER,
            IdentityAssertionClientCredentials::client_secret(
                CLIENT_ID,
                client_secret,
                IdentityAssertionClientAuthMethod::ClientSecretPost,
            ),
            provider,
        );
        let config_debug = format!("{config:?}");
        assert!(!config_debug.contains(client_secret));
        assert_eq!(
            format!("{:?}", SecretAssertion::new(secret_in_error)),
            "SecretAssertion([REDACTED])"
        );

        let mut manager = manager_with(http).await;
        let error = manager
            .authenticate_identity_assertion(config)
            .await
            .unwrap_err();
        let display = error.to_string();
        let debug = format!("{error:?}");
        for secret in [secret_in_error, client_secret] {
            assert!(!display.contains(secret));
            assert!(!debug.contains(secret));
        }
        assert!(display.contains("invalid_grant"));
    }

    #[tokio::test]
    async fn exchanges_against_a_local_mock_authorization_server() {
        use axum::{
            Router,
            body::Bytes,
            extract::State,
            http::{HeaderMap, StatusCode as AxumStatusCode, header::CONTENT_TYPE},
            routing::{get, post},
        };

        #[derive(Clone)]
        struct MockState {
            issuer: String,
            forms: Arc<StdMutex<Vec<HashMap<String, String>>>>,
        }

        async fn authorization_metadata(State(state): State<MockState>) -> (HeaderMap, String) {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, "application/json".parse().unwrap());
            (
                headers,
                serde_json::json!({
                    "issuer": state.issuer,
                    "token_endpoint": format!("{}/token", state.issuer),
                    "grant_types_supported": [JWT_BEARER_GRANT_TYPE],
                    "authorization_grant_profiles_supported": [ID_JAG_GRANT_PROFILE],
                    "token_endpoint_auth_methods_supported": ["client_secret_post"],
                })
                .to_string(),
            )
        }

        async fn token_endpoint(
            State(state): State<MockState>,
            body: Bytes,
        ) -> (AxumStatusCode, HeaderMap, String) {
            let form: HashMap<String, String> =
                url::form_urlencoded::parse(&body).into_owned().collect();
            state.forms.lock().unwrap().push(form.clone());
            let valid = form.get("grant_type").map(String::as_str) == Some(JWT_BEARER_GRANT_TYPE)
                && form.get("assertion").map(String::as_str) == Some(ASSERTION)
                && form.get("client_id").map(String::as_str) == Some(CLIENT_ID)
                && form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET);
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, "application/json".parse().unwrap());
            if valid {
                (
                    AxumStatusCode::OK,
                    headers,
                    serde_json::json!({
                        "access_token": "loopback-access-token",
                        "token_type": "Bearer",
                        "expires_in": 300,
                    })
                    .to_string(),
                )
            } else {
                (
                    AxumStatusCode::BAD_REQUEST,
                    headers,
                    serde_json::json!({"error": "invalid_grant"}).to_string(),
                )
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let forms = Arc::new(StdMutex::new(Vec::new()));
        let state = MockState {
            issuer: issuer.clone(),
            forms: forms.clone(),
        };
        let app = Router::new()
            .route(
                "/.well-known/oauth-authorization-server",
                get(authorization_metadata),
            )
            .route("/token", post(token_endpoint))
            .with_state(state);
        let server = tokio::spawn(async move { axum::serve(listener, app).await });

        let resource = format!("{issuer}/mcp");
        let provider = Arc::new(RecordingProvider::new([ASSERTION]));
        let credentials = IdentityAssertionClientCredentials::client_secret(
            CLIENT_ID,
            CLIENT_SECRET,
            IdentityAssertionClientAuthMethod::ClientSecretPost,
        );
        let config = IdentityAssertionConfig::new(
            resource.clone(),
            issuer.clone(),
            credentials,
            provider.clone(),
        );
        let mut manager = AuthorizationManager::new(resource).await.unwrap();
        let token = manager
            .authenticate_identity_assertion(config)
            .await
            .expect("loopback exchange");

        server.abort();
        assert_eq!(token.access_token().secret(), "loopback-access-token");
        assert_eq!(provider.calls().len(), 1);
        assert_eq!(forms.lock().unwrap().len(), 1);
    }

    #[cfg(feature = "transport-streamable-http-client")]
    mod transport_tests {
        use std::{convert::Infallible, sync::Arc};

        use futures::{StreamExt, stream::BoxStream};
        use http::{HeaderName, HeaderValue};

        use super::*;
        use crate::{
            model::{ClientJsonRpcMessage, ClientRequest, PingRequest, RequestId},
            transport::streamable_http_client::{
                AuthRequiredError, InsufficientScopeError, StreamableHttpClient,
                StreamableHttpError, StreamableHttpPostResponse,
            },
        };

        #[derive(Clone)]
        enum Rejection {
            Unauthorized,
            InsufficientScope(Option<String>),
        }

        #[derive(Clone)]
        struct ChallengeClient {
            rejected_token: String,
            rejection: Rejection,
            calls: Arc<StdMutex<Vec<Option<String>>>>,
            initial_barrier: Option<Arc<tokio::sync::Barrier>>,
        }

        impl ChallengeClient {
            fn new(rejected_token: &str, rejection: Rejection) -> Self {
                Self {
                    rejected_token: rejected_token.to_string(),
                    rejection,
                    calls: Arc::new(StdMutex::new(Vec::new())),
                    initial_barrier: None,
                }
            }

            fn with_initial_barrier(mut self, clients: usize) -> Self {
                self.initial_barrier = Some(Arc::new(tokio::sync::Barrier::new(clients)));
                self
            }
        }

        impl StreamableHttpClient for ChallengeClient {
            type Error = Infallible;

            async fn post_message(
                &self,
                _uri: Arc<str>,
                _message: ClientJsonRpcMessage,
                _session_id: Option<Arc<str>>,
                auth_token: Option<String>,
                _custom_headers: HashMap<HeaderName, HeaderValue>,
            ) -> Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
                self.calls
                    .lock()
                    .expect("challenge calls")
                    .push(auth_token.clone());
                if auth_token.as_deref() != Some(self.rejected_token.as_str()) {
                    return Ok(StreamableHttpPostResponse::Accepted);
                }

                if let Some(barrier) = &self.initial_barrier {
                    barrier.wait().await;
                }
                match &self.rejection {
                    Rejection::Unauthorized => Err(StreamableHttpError::AuthRequired(
                        AuthRequiredError::new("Bearer error=\"invalid_token\"".to_string()),
                    )),
                    Rejection::InsufficientScope(scope) => Err(
                        StreamableHttpError::InsufficientScope(InsufficientScopeError::new(
                            "Bearer error=\"insufficient_scope\"".to_string(),
                            scope.clone(),
                        )),
                    ),
                }
            }

            async fn delete_session(
                &self,
                _uri: Arc<str>,
                _session_id: Arc<str>,
                _auth_token: Option<String>,
                _custom_headers: HashMap<HeaderName, HeaderValue>,
            ) -> Result<(), StreamableHttpError<Self::Error>> {
                Ok(())
            }

            async fn get_stream(
                &self,
                _uri: Arc<str>,
                _session_id: Option<Arc<str>>,
                _last_event_id: Option<String>,
                _auth_token: Option<String>,
                _custom_headers: HashMap<HeaderName, HeaderValue>,
            ) -> Result<
                BoxStream<'static, Result<sse_stream::Sse, sse_stream::Error>>,
                StreamableHttpError<Self::Error>,
            > {
                Ok(futures::stream::empty().boxed())
            }
        }

        fn ping() -> ClientJsonRpcMessage {
            ClientJsonRpcMessage::request(
                ClientRequest::PingRequest(PingRequest::default()),
                RequestId::Number(1),
            )
        }

        async fn authenticated_client(
            rejection: Rejection,
            barrier_clients: Option<usize>,
        ) -> (
            AuthClient<ChallengeClient>,
            RecordingHttpClient,
            Arc<RecordingProvider>,
        ) {
            let http = RecordingHttpClient::with_responses(vec![
                metadata(ISSUER, &format!("{ISSUER}/token"), &["client_secret_post"]),
                token("rejected-token", 3600),
                token("replacement-token", 3600),
            ]);
            let provider = Arc::new(RecordingProvider::new(["assertion-1", "assertion-2"]));
            let mut manager = manager_with(http.clone()).await;
            manager
                .authenticate_identity_assertion(config(provider.clone()))
                .await
                .expect("initial exchange");
            let mut inner = ChallengeClient::new("rejected-token", rejection);
            if let Some(clients) = barrier_clients {
                inner = inner.with_initial_barrier(clients);
            }
            (AuthClient::new(inner, manager), http, provider)
        }

        #[tokio::test]
        async fn authentication_401_retries_with_a_fresh_assertion() {
            let (client, http, provider) =
                authenticated_client(Rejection::Unauthorized, None).await;

            let response = client
                .post_message(Arc::from(RESOURCE), ping(), None, None, HashMap::new())
                .await
                .expect("401 recovery");

            assert!(matches!(response, StreamableHttpPostResponse::Accepted));
            assert_eq!(provider.calls().len(), 2);
            let requests = http.requests();
            let token_forms: Vec<_> = requests
                .iter()
                .filter(|request| request.method == "POST")
                .map(form)
                .collect();
            assert_eq!(token_forms.len(), 2);
            assert!(token_forms[0].contains(&("assertion".to_string(), "assertion-1".to_string())));
            assert!(token_forms[1].contains(&("assertion".to_string(), "assertion-2".to_string())));
            assert_eq!(
                client.http_client.calls.lock().unwrap().as_slice(),
                &[
                    Some("rejected-token".to_string()),
                    Some("replacement-token".to_string())
                ]
            );
        }

        #[tokio::test]
        async fn concurrent_401s_cause_one_exchange() {
            const CLIENTS: usize = 16;
            let (client, http, provider) =
                authenticated_client(Rejection::Unauthorized, Some(CLIENTS)).await;

            let mut tasks = Vec::new();
            for id in 0..CLIENTS {
                let client = client.clone();
                tasks.push(tokio::spawn(async move {
                    client
                        .post_message(
                            Arc::from(RESOURCE),
                            ClientJsonRpcMessage::request(
                                ClientRequest::PingRequest(PingRequest::default()),
                                RequestId::Number(id as i64),
                            ),
                            None,
                            None,
                            HashMap::new(),
                        )
                        .await
                }));
            }
            for task in tasks {
                assert!(matches!(
                    task.await.unwrap().unwrap(),
                    StreamableHttpPostResponse::Accepted
                ));
            }

            assert_eq!(provider.calls().len(), 2);
            assert_eq!(
                http.requests()
                    .iter()
                    .filter(|request| request.method == "POST")
                    .count(),
                2,
                "one initial exchange and one shared 401 recovery"
            );
        }

        #[tokio::test]
        async fn insufficient_scope_unions_scopes_and_retries() {
            let (client, http, provider) = authenticated_client(
                Rejection::InsufficientScope(Some("mcp files:write".to_string())),
                None,
            )
            .await;

            let response = client
                .post_message(Arc::from(RESOURCE), ping(), None, None, HashMap::new())
                .await
                .expect("scope upgrade");

            assert!(matches!(response, StreamableHttpPostResponse::Accepted));
            assert_eq!(provider.calls().len(), 2);
            let requests = http.requests();
            let upgraded = requests
                .iter()
                .filter(|request| request.method == "POST")
                .nth(1)
                .expect("scope-upgrade exchange");
            assert!(form(upgraded).contains(&(
                "scope".to_string(),
                "mcp files:read files:write".to_string()
            )));
            assert_eq!(
                client
                    .auth_manager
                    .lock()
                    .await
                    .get_scope_upgrade_attempts()
                    .await,
                0
            );
        }

        #[tokio::test]
        async fn plain_403_is_not_reauthorized() {
            let (client, http, provider) =
                authenticated_client(Rejection::InsufficientScope(None), None).await;

            let error = client
                .post_message(Arc::from(RESOURCE), ping(), None, None, HashMap::new())
                .await
                .unwrap_err();

            assert!(matches!(error, StreamableHttpError::InsufficientScope(_)));
            assert_eq!(provider.calls().len(), 1);
            assert_eq!(
                http.requests()
                    .iter()
                    .filter(|request| request.method == "POST")
                    .count(),
                1
            );
        }
    }

    #[test]
    fn metadata_model_parses_id_jag_grant_profile_without_authorize_endpoint() {
        let metadata: AuthorizationMetadata = serde_json::from_value(serde_json::json!({
            "issuer": ISSUER,
            "token_endpoint": format!("{ISSUER}/token"),
            "authorization_grant_profiles_supported": [ID_JAG_GRANT_PROFILE],
        }))
        .unwrap();

        assert!(metadata.authorization_endpoint.is_empty());
        let profiles = metadata
            .authorization_grant_profiles_supported
            .expect("grant profiles");
        assert_eq!(profiles, vec![ID_JAG_GRANT_PROFILE.to_string()]);
    }
}
