use std::{collections::HashMap, sync::Arc};

use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use axum::{
    Form, Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use rmcp::transport::auth::{
    ID_JAG_GRANT_PROFILE, IdentityAssertionClientAuthMethod, IdentityAssertionClientCredentials,
    IdentityAssertionConfig, IdentityAssertionProvider, IdentityAssertionProviderError,
    JWT_BEARER_GRANT_TYPE, OAuthState, SecretAssertion,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;

const CLIENT_ID: &str = "example-client";
const CLIENT_SECRET: &str = "example-client-secret";
const IDP_CLIENT_ID: &str = "example-enterprise-login";
const MOCK_ID_TOKEN: &str = "mock-signed-in-employee-id-token";
const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ID_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:id_token";
const ID_JAG_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:id-jag";

#[derive(Clone)]
struct MockServices {
    issuer: String,
    resource: String,
    next_assertion: Arc<Mutex<u64>>,
    assertions: Arc<Mutex<HashMap<String, MockIdJagClaims>>>,
}

#[derive(Clone)]
struct MockIdJagClaims {
    audience: String,
    resource: String,
    client_id: String,
}

#[derive(Deserialize)]
struct IdpRequest {
    grant_type: String,
    requested_token_type: String,
    audience: String,
    resource: String,
    subject_token: String,
    subject_token_type: String,
    client_id: String,
}

#[derive(Serialize, Deserialize)]
struct IdpResponse {
    access_token: String,
    issued_token_type: String,
    token_type: String,
}

async fn mock_idp(
    State(state): State<MockServices>,
    Form(request): Form<IdpRequest>,
) -> Result<Json<IdpResponse>, (StatusCode, Json<Value>)> {
    if request.grant_type != TOKEN_EXCHANGE_GRANT_TYPE
        || request.requested_token_type != ID_JAG_TOKEN_TYPE
        || request.subject_token != MOCK_ID_TOKEN
        || request.subject_token_type != ID_TOKEN_TYPE
        || request.client_id != IDP_CLIENT_ID
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_request"})),
        ));
    }

    let mut next = state.next_assertion.lock().await;
    *next += 1;
    let assertion = format!("mock-id-jag-{next}");
    state.assertions.lock().await.insert(
        assertion.clone(),
        MockIdJagClaims {
            audience: request.audience,
            resource: request.resource,
            client_id: CLIENT_ID.to_string(),
        },
    );
    Ok(Json(IdpResponse {
        access_token: assertion,
        issued_token_type: ID_JAG_TOKEN_TYPE.to_string(),
        token_type: "N_A".to_string(),
    }))
}

async fn authorization_metadata(State(state): State<MockServices>) -> Json<Value> {
    Json(json!({
        "issuer": state.issuer,
        "token_endpoint": format!("{}/token", state.issuer),
        "grant_types_supported": [JWT_BEARER_GRANT_TYPE],
        "authorization_grant_profiles_supported": [ID_JAG_GRANT_PROFILE],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
    }))
}

async fn token_endpoint(
    State(state): State<MockServices>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let reject = || {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
    };
    if form.get("grant_type").map(String::as_str) != Some(JWT_BEARER_GRANT_TYPE)
        || form.get("client_id").map(String::as_str) != Some(CLIENT_ID)
        || form.get("client_secret").map(String::as_str) != Some(CLIENT_SECRET)
        || form.get("resource").map(String::as_str) != Some(state.resource.as_str())
    {
        return Err(reject());
    }

    let assertion = form.get("assertion").ok_or_else(reject)?;
    // Removing the assertion models the AS's one-time jti/replay check.
    let claims = state
        .assertions
        .lock()
        .await
        .remove(assertion)
        .ok_or_else(reject)?;
    if claims.audience != state.issuer
        || claims.resource != state.resource
        || claims.client_id != CLIENT_ID
    {
        return Err(reject());
    }

    Ok(Json(json!({
        "access_token": "mock-mcp-access-token",
        "token_type": "Bearer",
        "expires_in": 300,
        "scope": form.get("scope"),
    })))
}

struct MockEnterpriseIdp {
    endpoint: String,
    idp_client_id: String,
    http: reqwest::Client,
}

#[async_trait]
impl IdentityAssertionProvider for MockEnterpriseIdp {
    async fn provide_assertion(
        &self,
        audience: &str,
        resource: &str,
    ) -> Result<SecretAssertion, IdentityAssertionProviderError> {
        // This callback is deployment code. In production it would use the
        // signed-in employee's IdP session in an RFC 8693 token exchange.
        let response = self
            .http
            .post(&self.endpoint)
            .form(&[
                ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                ("requested_token_type", ID_JAG_TOKEN_TYPE),
                ("audience", audience),
                ("resource", resource),
                ("subject_token", MOCK_ID_TOKEN),
                ("subject_token_type", ID_TOKEN_TYPE),
                ("client_id", self.idp_client_id.as_str()),
            ])
            .send()
            .await
            .map_err(|_| IdentityAssertionProviderError::new("mock IdP request failed"))?
            .error_for_status()
            .map_err(|_| IdentityAssertionProviderError::new("mock IdP rejected the request"))?
            .json::<IdpResponse>()
            .await
            .map_err(|_| IdentityAssertionProviderError::new("invalid mock IdP response"))?;
        if response.issued_token_type != ID_JAG_TOKEN_TYPE || response.token_type != "N_A" {
            return Err(IdentityAssertionProviderError::new(
                "mock IdP returned the wrong token type",
            ));
        }
        Ok(SecretAssertion::new(response.access_token))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let authorization_server_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind mock authorization server")?;
    let idp_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind mock enterprise IdP")?;
    let issuer = format!("http://{}", authorization_server_listener.local_addr()?);
    let idp_endpoint = format!("http://{}/token", idp_listener.local_addr()?);
    let resource = format!("{issuer}/mcp");
    let state = MockServices {
        issuer: issuer.clone(),
        resource: resource.clone(),
        next_assertion: Arc::new(Mutex::new(0)),
        assertions: Arc::new(Mutex::new(HashMap::new())),
    };
    let idp_app = Router::new()
        .route("/token", post(mock_idp))
        .with_state(state.clone());
    let authorization_server_app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_metadata),
        )
        .route("/token", post(token_endpoint))
        .with_state(state);
    let idp_server = tokio::spawn(async move { axum::serve(idp_listener, idp_app).await });
    let authorization_server = tokio::spawn(async move {
        axum::serve(authorization_server_listener, authorization_server_app).await
    });

    let provider = Arc::new(MockEnterpriseIdp {
        endpoint: idp_endpoint.clone(),
        idp_client_id: IDP_CLIENT_ID.to_string(),
        http: reqwest::Client::new(),
    });
    let credentials = IdentityAssertionClientCredentials::client_secret(
        CLIENT_ID,
        CLIENT_SECRET,
        IdentityAssertionClientAuthMethod::ClientSecretPost,
    );
    let config = IdentityAssertionConfig::new(&resource, &issuer, credentials, provider)
        .with_scopes(vec!["notes:read".to_string()]);

    let mut oauth = OAuthState::new(&resource, None)
        .await
        .context("create OAuth state")?;
    oauth
        .authenticate_identity_assertion(config)
        .await
        .context("exchange ID-JAG")?;
    let manager = oauth
        .into_authorization_manager()
        .ok_or_else(|| anyhow!("identity assertion flow did not authorize"))?;

    // The assertion has already been discarded. The ordinary MCP bearer token
    // is cached until expiry and is what AuthClient attaches to MCP requests.
    let access_token = manager.get_access_token().await?;
    assert_eq!(access_token, "mock-mcp-access-token");
    println!("Enterprise-managed authorization completed via IdP {idp_endpoint} and AS {issuer}");

    idp_server.abort();
    authorization_server.abort();
    Ok(())
}
