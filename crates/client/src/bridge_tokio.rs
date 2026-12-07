//! The event bridge for tokio frontends (redesign slice 4, the `tokio`
//! feature): the same bridge as [`crate::bridge::watch`], with the
//! updates as a [`futures_core::Stream`] and commands as futures.
//!
//! The bridge itself still runs on its own thread, so it needs no
//! runtime; only [`AsyncCommandHandle::call`] uses the caller's runtime,
//! to run the blocking command off the async threads.

use std::pin::Pin;
use std::task::{Context, Poll};

use crate::ClientError;
use crate::VeilportClient;
use crate::bridge::{BridgeConfig, CommandHandle, Update};

/// Starts the bridge: the updates arrive on the stream, and the handle
/// runs commands and stops it.
pub fn watch_async(config: BridgeConfig) -> (UpdateStream, AsyncCommandHandle) {
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    let handle = crate::bridge::start(config, Box::new(TokioSink(sender)));
    (
        UpdateStream { receiver },
        AsyncCommandHandle { inner: handle },
    )
}

/// The tokio channel's sink: its sender knows when the stream is gone.
struct TokioSink(tokio::sync::mpsc::UnboundedSender<Update>);

impl crate::bridge::Sink for TokioSink {
    fn send(&self, update: Update) -> bool {
        self.0.send(update).is_ok()
    }

    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
}

/// The bridge's updates as a stream. It ends when the bridge stops;
/// dropping it stops the bridge within about one poll slice.
#[derive(Debug)]
pub struct UpdateStream {
    receiver: tokio::sync::mpsc::UnboundedReceiver<Update>,
}

impl UpdateStream {
    /// The next update, or `None` once the bridge has stopped.
    pub async fn recv(&mut self) -> Option<Update> {
        self.receiver.recv().await
    }
}

impl futures_core::Stream for UpdateStream {
    type Item = Update;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Update>> {
        self.receiver.poll_recv(cx)
    }
}

/// [`CommandHandle`] for async code. Cloning it is cheap; the bridge
/// stops when the last clone (of either kind) is dropped.
#[derive(Debug, Clone)]
pub struct AsyncCommandHandle {
    inner: CommandHandle,
}

impl AsyncCommandHandle {
    /// Runs `command` like [`CommandHandle::call`], on tokio's blocking
    /// pool. A command that panics is reported as an I/O error.
    pub async fn call<T, F>(&self, command: F) -> Result<T, ClientError>
    where
        T: Send + 'static,
        F: FnOnce(&mut VeilportClient) -> Result<T, ClientError> + Send + 'static,
    {
        let handle = self.inner.clone();
        tokio::task::spawn_blocking(move || handle.call(command))
            .await
            .unwrap_or_else(|error| {
                Err(ClientError::Io(std::io::Error::other(format!(
                    "the command did not finish: {error}"
                ))))
            })
    }

    /// Stops the bridge, waiting for its thread on the blocking pool.
    pub async fn shutdown(&self) {
        let handle = self.inner.clone();
        let _ = tokio::task::spawn_blocking(move || handle.shutdown()).await;
    }

    /// The blocking handle, for code that is not async.
    pub fn blocking(&self) -> &CommandHandle {
        &self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IpcSecurityChecks;
    use crate::bridge::SnapshotCause;
    use std::future::Future;
    use std::sync::Arc;
    use std::time::Duration;
    use veilport_frontend_api::{
        ClientSurface, DaemonState, NetworkIntegration, Request, RequestResult, RpcError, VpnState,
    };
    use veilport_ipc::EventBus;

    struct Daemon {
        bus: EventBus,
    }

    impl veilport_ipc::RequestHandler for Daemon {
        fn daemon_version(&self) -> &str {
            "async"
        }
        fn latest_event_seq(&self) -> u64 {
            0
        }
        fn event_bus(&self) -> &EventBus {
            &self.bus
        }
        fn handle(
            &self,
            _ctx: &veilport_ipc::SessionContext,
            request: Request,
        ) -> Result<RequestResult, RpcError> {
            match request {
                Request::GetState => Ok(RequestResult::State {
                    state: DaemonState {
                        protocol_version: 1,
                        daemon_version: "async".into(),
                        vpn_state: VpnState::Disconnected,
                        network_integration: NetworkIntegration::Auto,
                        active_owner_uid: None,
                        latest_event_seq: Some(0),
                        features: None,
                        forwarded_port: None,
                        agent_wait: None,
                        connection: None,
                        kill_switch: None,
                    },
                }),
                Request::Ping { nonce } => Ok(RequestResult::Pong { nonce }),
                other => Err(RpcError::new(
                    veilport_frontend_api::RpcErrorCode::NotImplemented,
                    format!("{other:?}"),
                )),
            }
        }
    }

    /// A runtime built by hand: the SDK's tokio has no `macros`.
    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    /// Polls the stream through the `Stream` trait, as a combinator
    /// library would.
    async fn next(stream: &mut UpdateStream) -> Option<Update> {
        std::future::poll_fn(|cx| futures_core::Stream::poll_next(Pin::new(&mut *stream), cx)).await
    }

    #[test]
    fn the_stream_yields_updates_and_commands_run() {
        let dir = tempfile::tempdir().unwrap();
        let server = veilport_ipc::test_util::TestServer::start(
            dir.path(),
            "a.sock",
            Arc::new(Daemon {
                bus: EventBus::new(),
            }),
        )
        .unwrap();
        let config = BridgeConfig {
            poll_slice: Duration::from_millis(20),
            ..BridgeConfig::new(
                server.socket_path().to_owned(),
                ClientSurface::Other,
                IpcSecurityChecks::dev_unchecked(),
            )
        };
        block_on(async move {
            let (mut stream, handle) = watch_async(config);
            assert!(matches!(
                next(&mut stream).await,
                Some(Update::Linked { .. })
            ));
            assert!(matches!(
                next(&mut stream).await,
                Some(Update::Snapshot {
                    cause: SnapshotCause::Initial,
                    ..
                })
            ));
            let nonce = handle.call(|client| client.ping()).await.unwrap();
            assert_eq!(nonce, "ping");
            handle.shutdown().await;
            assert!(handle.blocking().is_shut_down());
            while stream.recv().await.is_some() {}
        });
    }

    /// Dropping the stream on a quiet link stops the bridge and releases
    /// its daemon session, though no update is due.
    #[test]
    fn dropping_the_stream_stops_the_bridge() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Arc::new(Daemon {
            bus: EventBus::new(),
        });
        let server =
            veilport_ipc::test_util::TestServer::start(dir.path(), "a.sock", Arc::clone(&daemon))
                .unwrap();
        let config = BridgeConfig {
            poll_slice: Duration::from_millis(20),
            ..BridgeConfig::new(
                server.socket_path().to_owned(),
                ClientSurface::Other,
                IpcSecurityChecks::dev_unchecked(),
            )
        };
        let handle = block_on(async move {
            let (mut stream, handle) = watch_async(config);
            assert!(matches!(
                next(&mut stream).await,
                Some(Update::Linked { .. })
            ));
            assert!(matches!(
                next(&mut stream).await,
                Some(Update::Snapshot { .. })
            ));
            handle
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while daemon.bus.active_sessions() != 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the bridge kept its session after the stream was dropped"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!handle.blocking().is_shut_down());
    }
}
