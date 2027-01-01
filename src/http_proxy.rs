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
    Method, Request, Response, StatusCode, Version,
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
use tokio_util::task::AbortOnDropHandle;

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

/// Idle same-origin upstream HTTP/1 connections retained per client.
const UPSTREAM_POOL_MAX_IDLE: usize = 4;
/// How long an idle upstream connection may hold its target session and
/// admission reservation before it is closed.
const UPSTREAM_POOL_IDLE: Duration = Duration::from_secs(2);
const UPSTREAM_POOL_SWEEP: Duration = Duration::from_millis(500);

/// One idle HTTP/1 upstream connection. The driver task owns the virtual IO
/// and therefore the target session; dropping the entry aborts the driver and
/// starts the existing bounded session drain.
struct PooledUpstream {
    target: String,
    sender: hyper::client::conn::http1::SendRequest<Incoming>,
    driver: AbortTask,
    idle_since: std::time::Instant,
}

impl PooledUpstream {
    fn usable(&self, now: std::time::Instant) -> bool {
        !self.sender.is_closed() && now.duration_since(self.idle_since) < UPSTREAM_POOL_IDLE
    }
}

/// Bounded client-wide pool of idle upstream HTTP/1 connections, keyed by the
/// selected origin authority. Idle entries hold their session reservation, so
/// the pool size and idle lifetime are both small; admission exhaustion clears
/// the pool before rejecting a request.
#[derive(Default)]
pub(crate) struct UpstreamPool {
    entries: Mutex<Vec<PooledUpstream>>,
    reaper: Mutex<Option<AbortOnDropHandle<()>>>,
}

impl UpstreamPool {
    fn checkout(&self, target: &str) -> Option<Exchange> {
        let now = std::time::Instant::now();
        let mut entries = self.entries.lock_unpoisoned();
        entries.retain(|entry| entry.usable(now));
        let index = entries
            .iter()
            .rposition(|entry| entry.target == target && entry.sender.is_ready())?;
        let entry = entries.remove(index);
        Some(Exchange {
            sender: entry.sender,
            driver: entry.driver,
        })
    }

    fn put(self: &Arc<Self>, target: String, exchange: Exchange) {
        let now = std::time::Instant::now();
        {
            let mut entries = self.entries.lock_unpoisoned();
            entries.retain(|entry| entry.usable(now));
            if entries.len() >= UPSTREAM_POOL_MAX_IDLE {
                if let Some((index, _)) = entries
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, entry)| entry.idle_since)
                {
                    entries.remove(index);
                }
            }
            entries.push(PooledUpstream {
                target,
                sender: exchange.sender,
                driver: exchange.driver,
                idle_since: now,
            });
        }
        self.ensure_reaper();
    }

    fn clear(&self) {
        self.entries.lock_unpoisoned().clear();
    }

    fn expire_idle(&self) {
        let now = std::time::Instant::now();
        self.entries
            .lock_unpoisoned()
            .retain(|entry| entry.usable(now));
    }

    // Expire idle entries even when no further HTTP request arrives, so an
    // idle pooled connection cannot retain a session reservation forever.
    fn ensure_reaper(self: &Arc<Self>) {
        let mut reaper = self.reaper.lock_unpoisoned();
        if reaper.is_some() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let pool = Arc::downgrade(self);
        *reaper = Some(AbortOnDropHandle::new(handle.spawn(async move {
            let mut tick = tokio::time::interval(UPSTREAM_POOL_SWEEP);
            loop {
                tick.tick().await;
                let Some(pool) = pool.upgrade() else {
                    break;
                };
                pool.expire_idle();
            }
        })));
    }
}

/// Live connection handles owned by a streaming response. They return to the
/// pool only after the response body reaches EOF on a reusable connection.
struct Exchange {
    sender: hyper::client::conn::http1::SendRequest<Incoming>,
    driver: AbortTask,
}

// Dropping an interrupted response also stops its HTTP driver, which in turn
// drops the virtual IO and starts the bounded direct/resumable session drain.
struct UpstreamBody {
    body: Incoming,
    exchange: Option<Exchange>,
    pool: Arc<UpstreamPool>,
    target: String,
    reusable: bool,
}
impl UpstreamBody {
    fn release_exchange(&mut self) {
        if let Some(exchange) = self.exchange.take() {
            if self.reusable {
                self.pool.put(self.target.clone(), exchange);
            }
        }
    }
}
impl Body for UpstreamBody {
    type Data = Bytes;
    type Error = hyper::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.as_mut().get_mut();
        let polled = Pin::new(&mut this.body).poll_frame(cx);
        match polled {
            Poll::Ready(None) => {
                this.release_exchange();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                // A failed body cannot leave the connection reusable.
                this.exchange = None;
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                // Hyper may stop after the frame that completes a
                // Content-Length body without polling for `None` again.
                if this.body.is_end_stream() {
                    this.release_exchange();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Pending => Poll::Pending,
        }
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
    // One in-place pass: avoids materialising a second owned name list for
    // every request and response.
    headers.retain(|name, _| socks::should_forward_header(name.as_str(), &tokens, chunked));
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

fn connection_has_token(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|item| item.trim().eq_ignore_ascii_case(token))
}

/// Whether the origin response leaves its HTTP/1 connection reusable.
fn response_allows_reuse(response: &Response<Incoming>) -> bool {
    if response.status() == StatusCode::SWITCHING_PROTOCOLS
        || connection_has_token(response.headers(), "close")
    {
        return false;
    }
    response.version() != Version::HTTP_10 || connection_has_token(response.headers(), "keep-alive")
}

fn finish_response(
    mut response: Response<Incoming>,
    sender: hyper::client::conn::http1::SendRequest<Incoming>,
    driver: AbortTask,
    pool: &Arc<UpstreamPool>,
    target: String,
) -> Result<Response<ProxyBody>> {
    let reusable = response_allows_reuse(&response);
    // Hyper decodes and re-encodes the response body, including chunked framing.
    strip_hop_headers(response.headers_mut(), false)?;
    let mut exchange = Some(Exchange { sender, driver });
    Ok(response.map(move |body| {
        if body.is_end_stream() {
            // Empty bodies (for example Content-Length: 0) may never be polled.
            if let Some(exchange) = exchange.take() {
                if reusable {
                    pool.put(target.clone(), exchange);
                }
            }
        }
        UpstreamBody {
            body,
            exchange,
            pool: pool.clone(),
            target,
            reusable,
        }
        .map_err(anyhow::Error::new)
        .boxed_unsync()
    }))
}

/// Reserve admission credit, releasing idle pooled upstream sessions first if
/// the budget is exhausted. Their sessions release credit asynchronously, so
/// the retry is bounded and only runs on the exhausted path.
async fn reserve_session(
    transport: &ClientTransport,
    pool: &Arc<UpstreamPool>,
) -> Result<Reservation> {
    match transport.reserve_session() {
        Ok(reservation) => Ok(reservation),
        Err(error) => {
            pool.clear();
            for attempt in 0..10 {
                if attempt > 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                tokio::task::yield_now().await;
                if let Ok(reservation) = transport.reserve_session() {
                    return Ok(reservation);
                }
            }
            Err(error)
        }
    }
}

async fn forward(
    mut request: Request<Incoming>,
    first: &Mutex<Option<(String, Reservation)>>,
    pool: &Arc<UpstreamPool>,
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
    // Prefer an idle upstream connection for the same origin. A pooled
    // connection that refuses the request before serialization returns it
    // intact, so falling back to a fresh session cannot duplicate a request.
    if let Some(exchange) = pool.checkout(&target) {
        let Exchange { mut sender, driver } = exchange;
        match sender.try_send_request(request).await {
            Ok(response) => {
                drop(reservation);
                return finish_response(response, sender, driver, pool, target);
            }
            Err(mut error) => match error.take_message() {
                Some(recovered) => {
                    drop(driver);
                    request = recovered;
                }
                None => return Err(error.into_error().into()),
            },
        }
    }
    let reservation = match match reservation {
        Some(reservation) => Ok(reservation),
        None => reserve_session(&transport, pool).await,
    } {
        Ok(reservation) => reservation,
        Err(_) => return Ok(error_response(StatusCode::SERVICE_UNAVAILABLE)),
    };
    // A fresh request gets its own target stream; the physical TLS/QUIC
    // carrier still reuses the existing transport pools. Bodies stay streamed.
    let (io, remote) = tokio::io::duplex(64 * 1024);
    let drain_timeout = Duration::from_secs(cfg.path_timeout_secs);
    let session_target = target.clone();
    let session = tokio::spawn(async move {
        if let Err(error) =
            run_session(remote, session_target, reservation, transport, cfg, hub).await
        {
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
    match sender.try_send_request(request).await {
        Ok(response) => finish_response(response, sender, driver, pool, target),
        Err(error) => Err(error.into_error().into()),
    }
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
    let pool = hub.http_pool.clone();
    let service = service_fn(move |request| {
        let (first, pool, transport, cfg, hub) = (
            first.clone(),
            pool.clone(),
            transport.clone(),
            cfg.clone(),
            hub.clone(),
        );
        async move {
            let response = match forward(request, &first, &pool, transport, cfg, hub).await {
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
