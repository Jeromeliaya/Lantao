//! HTTP/1 requests retain message boundaries instead of becoming a raw tunnel.
use crate::{
    client::{self, Hub},
    config::ClientConfig,
    core::Peer,
    resources::Reservation,
    socks,
    transport::ClientTransport,
    MutexExt as _,
};
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full};
use hyper::{
    body::{Body, Frame, Incoming, SizeHint},
    header::{HeaderMap, HeaderValue, CONNECTION, HOST},
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    task::JoinHandle,
};

type ProxyBody = UnsyncBoxBody<Bytes, anyhow::Error>;

struct AbortTask(JoinHandle<()>);
impl Drop for AbortTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct UpstreamIo {
    io: DuplexStream,
    _session: SessionTask,
}

// Dropping the HTTP side half-closes the duplex stream. Let a healthy session
// propagate that EOF/FIN before cancelling it; immediate cancellation can leave
// a resumable target waiting for a path that will never reconnect.
struct SessionTask {
    task: Option<JoinHandle<()>>,
    drain_timeout: Duration,
}
impl Drop for SessionTask {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            let timeout = self.drain_timeout;
            tokio::spawn(async move {
                let mut task = AbortTask(task);
                let _ = tokio::time::timeout(timeout, &mut task.0).await;
            });
        }
    }
}
impl AsyncRead for UpstreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl AsyncWrite for UpstreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

// Dropping an interrupted response also stops its HTTP driver, which in turn
// drops the virtual IO and starts the bounded direct/resumable session drain.
struct UpstreamBody {
    body: Incoming,
    _driver: AbortTask,
}
impl Body for UpstreamBody {
    type Data = Bytes;
    type Error = hyper::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, hyper::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

fn error_response(status: StatusCode) -> Response<ProxyBody> {
    let mut response = Response::new(
        Full::new(Bytes::new())
            .map_err(|never: Infallible| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    response
}

fn strip_hop_headers(headers: &mut HeaderMap, chunked: bool) -> Result<()> {
    let fields: Vec<_> = headers
        .get_all(CONNECTION)
        .iter()
        .map(|value| Ok(("connection", value.to_str()?, "")))
        .collect::<Result<_>>()?;
    let tokens = socks::connection_header_tokens(&fields);
    let remove: Vec<_> = headers
        .keys()
        .filter(|name| !socks::should_forward_header(name.as_str(), &tokens, chunked))
        .cloned()
        .collect();
    for name in remove {
        headers.remove(name);
    }
    Ok(())
}

fn prepare_request(
    request: &mut Request<Incoming>,
    first_target: Option<String>,
) -> Result<String> {
    ensure!(
        request.method() != Method::CONNECT,
        "CONNECT requires a fresh connection"
    );
    let target = if let Some(target) = first_target {
        target
    } else if let Some(authority) = request.uri().authority() {
        ensure!(
            request
                .uri()
                .scheme_str()
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http")),
            "unsupported HTTP scheme"
        );
        socks::parse_authority(authority.as_str(), Some(80))?
    } else {
        let mut hosts = request.headers().get_all(HOST).iter();
        let host = hosts.next().context("missing Host header")?;
        ensure!(hosts.next().is_none(), "duplicate Host header");
        socks::parse_authority(host.to_str()?, Some(80))?
    };
    let fields: Vec<_> = request
        .headers()
        .iter()
        .filter(|(name, _)| matches!(name.as_str(), "transfer-encoding" | "content-length"))
        .map(|(name, value)| Ok((name.as_str(), value.to_str()?, "")))
        .collect::<Result<_>>()?;
    let chunked = socks::request_uses_chunked_transfer_encoding(&fields)?;
    strip_hop_headers(request.headers_mut(), chunked)?;
    // Use the selected authority, including for the pre-admitted first request.
    // A conflicting Host must not select another origin virtual host.
    request
        .headers_mut()
        .insert(HOST, HeaderValue::from_str(&target)?);
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str());
    // Absolute URIs can omit the path before a query. Origin-form cannot.
    *request.uri_mut() = if path.starts_with('?') {
        format!("/{path}").parse()?
    } else {
        path.parse()?
    };
    Ok(target)
}

async fn run_session(
    io: DuplexStream,
    target: String,
    reservation: Reservation,
    transport: Arc<ClientTransport>,
    cfg: Arc<ClientConfig>,
    hub: Hub,
) -> Result<()> {
    if cfg.fast_path {
        return client::start_direct_session_reserved(io, target, transport, cfg, hub, reservation)
            .await;
    }
    let peer = Peer::start_with_config_and_reservation(
        io,
        client::core_config(&cfg),
        Arc::new(reservation),
    );
    let _cancel = peer.cancel.clone().drop_guard();
    client::start_tcp_session(peer.clone(), target, transport, cfg, hub).await?;
    // The controller retires carriers and flushes the final ACK/CLOSE before
    // cancelling the peer. Observing is_finished and cancelling here would race
    // that retirement and leave the server's reservation waiting for an ACK.
    peer.cancel.cancelled().await;
    Ok(())
}

async fn forward(
    mut request: Request<Incoming>,
    first: &Mutex<Option<(String, Reservation)>>,
    transport: Arc<ClientTransport>,
    cfg: Arc<ClientConfig>,
    hub: Hub,
) -> Result<Response<ProxyBody>> {
    let initial = first.lock_unpoisoned().take();
    let (first_target, reservation) = match initial {
        Some((target, reservation)) => (Some(target), Some(reservation)),
        None => (None, None),
    };
    let target = match prepare_request(&mut request, first_target) {
        Ok(target) => target,
        Err(error) => {
            tracing::debug!(%error, "HTTP request rejected");
            return Ok(error_response(StatusCode::BAD_REQUEST));
        }
    };
    let reservation = match reservation
        .map(Ok)
        .unwrap_or_else(|| transport.reserve_session())
    {
        Ok(reservation) => reservation,
        Err(_) => return Ok(error_response(StatusCode::SERVICE_UNAVAILABLE)),
    };
    // Each HTTP request gets its own target stream; the physical TLS/QUIC
    // carrier still reuses the existing transport pools. Bodies stay streamed.
    let (io, remote) = tokio::io::duplex(64 * 1024);
    let drain_timeout = Duration::from_secs(cfg.path_timeout_secs);
    let session = tokio::spawn(async move {
        if let Err(error) = run_session(remote, target, reservation, transport, cfg, hub).await {
            tracing::debug!(%error, "HTTP upstream session closed");
        }
    });
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_header_size(64 * 1024)
        .handshake(TokioIo::new(UpstreamIo {
            io,
            _session: SessionTask {
                task: Some(session),
                drain_timeout,
            },
        }))
        .await?;
    let driver = AbortTask(tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::debug!(%error, "HTTP upstream connection closed");
        }
    }));
    let mut response = sender.send_request(request).await?;
    // Hyper decodes and re-encodes the response body, including chunked framing.
    strip_hop_headers(response.headers_mut(), false)?;
    Ok(response.map(|body| {
        UpstreamBody {
            body,
            _driver: driver,
        }
        .map_err(anyhow::Error::new)
        .boxed_unsync()
    }))
}

pub(crate) async fn serve<S>(
    io: S,
    target: String,
    reservation: Reservation,
    transport: Arc<ClientTransport>,
    cfg: Arc<ClientConfig>,
    hub: Hub,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let first = Arc::new(Mutex::new(Some((target, reservation))));
    let service = service_fn(move |request| {
        let (first, transport, cfg, hub) =
            (first.clone(), transport.clone(), cfg.clone(), hub.clone());
        async move {
            let response = match forward(request, &first, transport, cfg, hub).await {
                Ok(response) => response,
                Err(error) => {
                    tracing::debug!(%error, "HTTP upstream request failed");
                    error_response(StatusCode::BAD_GATEWAY)
                }
            };
            Ok::<_, Infallible>(response)
        }
    });
    hyper::server::conn::http1::Builder::new()
        .half_close(true)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_header_size(16 * 1024)
        .max_buf_size(16 * 1024)
        .serve_connection(TokioIo::new(io), service)
        .await?;
    Ok(())
}
