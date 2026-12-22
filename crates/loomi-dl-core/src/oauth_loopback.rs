use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Query;
use axum::response::Html;
use axum::routing::get;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, oneshot};
use tokio_util::sync::CancellationToken;

use crate::error::{ErrorCode, LoomiError, LoomiResult};

/// Outcome delivered by the ephemeral `127.0.0.1:0` OAuth loopback callback server.
#[derive(Debug, Clone)]
pub enum OAuthCallbackOutcome {
    Code(String),
    Rejected(String),
    Expired,
    Cancelled,
}

/// Active loopback listener holding its bound callback URL, CSRF state, and cancel trigger.
pub struct OAuthLoopbackHandle {
    pub redirect_uri: String,
    pub state: String,
    cancel: CancellationToken,
}

impl OAuthLoopbackHandle {
    pub fn cancel(&self) {
        self.cancel.cancel();
    }
}

/// Spawns a temporary HTTP callback server bound strictly to `127.0.0.1:0`.
/// Validates the one-shot `state` parameter, immediately tears down the listener after
/// receiving the matching callback (or on timeout/cancel), and forwards the outcome.
pub async fn start_oauth_loopback(
    timeout: Duration,
) -> LoomiResult<(OAuthLoopbackHandle, oneshot::Receiver<OAuthCallbackOutcome>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("cannot bind OAuth loopback listener: {err}"),
        )
    })?;
    let addr = listener.local_addr().map_err(|err| {
        LoomiError::new(
            ErrorCode::InvalidConfig,
            format!("cannot read OAuth loopback addr: {err}"),
        )
    })?;
    let state = uuid::Uuid::new_v4().simple().to_string();
    let redirect_uri = format!("http://127.0.0.1:{}/callback", addr.port());
    let cancel = CancellationToken::new();
    let (result_tx, result_rx) = oneshot::channel::<OAuthCallbackOutcome>();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let expected_state = state.clone();
    let state_tx = Arc::new(Mutex::new(Some((result_tx, shutdown_tx))));
    let app = Router::new().route(
        "/callback",
        get(move |Query(params): Query<BTreeMap<String, String>>| {
            let expected = expected_state.clone();
            let slot = state_tx.clone();
            async move {
                let got_state = params.get("state").map(String::as_str).unwrap_or("");
                if got_state != expected {
                    return Html("<html><body><h3>Invalid OAuth state</h3></body></html>");
                }
                let outcome = if let Some(err) = params.get("error") {
                    OAuthCallbackOutcome::Rejected(err.clone())
                } else if let Some(code) = params.get("code") {
                    if code.trim().is_empty() {
                        OAuthCallbackOutcome::Rejected("empty authorization code".to_string())
                    } else {
                        OAuthCallbackOutcome::Code(code.clone())
                    }
                } else {
                    OAuthCallbackOutcome::Rejected("missing authorization code".to_string())
                };
                if let Some((res_tx, sd_tx)) = slot.lock().await.take() {
                    let _ = res_tx.send(outcome);
                    let _ = sd_tx.send(());
                }
                Html("<html><body><h3>Authorization received. You may close this window.</h3></body></html>")
            }
        }),
    );

    let cancel_srv = cancel.clone();
    let cancel_timeout = cancel.clone();

    tokio::spawn(async move {
        let server_fut = axum::serve(listener, app).with_graceful_shutdown(async move {
            tokio::select! {
                _ = shutdown_rx => {}
                _ = cancel_srv.cancelled() => {}
            }
        });
        let _ = server_fut.await;
    });

    // Race callback reception against timeout and explicit cancel so the caller gets a single terminal result.
    let (final_tx, final_rx) = oneshot::channel();
    tokio::spawn(async move {
        tokio::select! {
            res = result_rx => {
                if let Ok(outcome) = res {
                    let _ = final_tx.send(outcome);
                }
            }
            _ = cancel_timeout.cancelled() => {
                let _ = final_tx.send(OAuthCallbackOutcome::Cancelled);
            }
            _ = tokio::time::sleep(timeout) => {
                cancel_timeout.cancel();
                let _ = final_tx.send(OAuthCallbackOutcome::Expired);
            }
        }
    });

    Ok((
        OAuthLoopbackHandle {
            redirect_uri,
            state,
            cancel,
        },
        final_rx,
    ))
}
