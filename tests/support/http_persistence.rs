use super::*;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;

#[derive(Debug)]
struct Observed {
    path: String,
    host: String,
    proxy_auth: bool,
    hop_header: bool,
    body: Bytes,
}

async fn origin(
    count: usize,
    reply: &'static [u8],
) -> Result<(
    SocketAddr,
    mpsc::Receiver<Observed>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<Result<()>>,
)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = mpsc::channel(count);
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_task = accepts.clone();
    let task = tokio::spawn(async move {
        let observed = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(tokio::sync::Notify::new());
        let mut workers = JoinSet::new();
        loop {
            tokio::select! {
                _ = done.notified() => break,
                accepted = listener.accept() => {
                    let (socket, _) = accepted?;
                    accepts_task.fetch_add(1, Ordering::SeqCst);
                    let (tx, observed, done) =
                        (tx.clone(), observed.clone(), done.clone());
                    workers.spawn(async move {
                        let service = service_fn(move |request: Request<Incoming>| {
                            let (tx, observed, done) =
                                (tx.clone(), observed.clone(), done.clone());
                            async move {
                                let (parts, body) = request.into_parts();
                                let observed_request = Observed {
                                    path: parts.uri.to_string(),
                                    host: parts.headers["host"].to_str()?.to_owned(),
                                    proxy_auth: parts.headers.contains_key("proxy-authorization"),
                                    hop_header: parts.headers.contains_key("x-private-hop"),
                                    body: body.collect().await?.to_bytes(),
                                };
                                tx.send(observed_request).await?;
                                if observed.fetch_add(1, Ordering::SeqCst) + 1 == count {
                                    done.notify_one();
                                }
                                Ok::<_, anyhow::Error>(Response::new(Full::new(
                                    Bytes::from_static(reply),
                                )))
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(socket), service)
                            .await;
                        Ok::<_, anyhow::Error>(())
                    });
                }
            }
        }
        // Give the last response time to flush, then close origin connections
        // that the client may still hold idle in its upstream pool.
        let _ = timeout(Duration::from_millis(300), async {
            while workers.join_next().await.is_some() {}
        })
        .await;
        workers.abort_all();
        while workers.join_next().await.is_some() {}
        Ok(())
    });
    Ok((addr, rx, accepts, task))
}

async fn response(socket: &mut TcpStream) -> Result<Vec<u8>> {
    let head = response_head(socket).await?;
    ensure!(
        head.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "unexpected response: {:?}",
        String::from_utf8_lossy(&head)
    );
    let text = String::from_utf8(head)?.to_ascii_lowercase();
    let length: usize = text
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .context("response has no Content-Length")?
        .trim()
        .parse()?;
    let mut body = vec![0; length];
    socket.read_exact(&mut body).await?;
    Ok(body)
}

async fn response_head(socket: &mut TcpStream) -> Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await?);
        ensure!(head.len() < 16 * 1024, "response header too large");
    }
    Ok(head)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn query_only_http_targets_gain_a_root_path_on_every_request() -> Result<()> {
    bounded(async {
        for wire_version in [3, 4] {
            let mut fixture = Fixture::start(Options {
                wire_version,
                ..Options::only(false)
            }).await?;
            let (address, mut observations, _accepts, origin_task) = origin(2, b"ok").await?;
            let mut socket = TcpStream::connect(&fixture.cfg.socks_listen).await?;
            let request = format!(
                "GET http://{address}?first=1 HTTP/1.1\r\nHost: {address}\r\n\r\n\
                 GET http://{address}?key=a%2Fb&key=c HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
            );
            socket.write_all(request.as_bytes()).await?;
            for path in ["/?first=1", "/?key=a%2Fb&key=c"] {
                ensure!(response(&mut socket).await? == b"ok");
                let observed = observations.recv().await.context("missing origin request")?;
                ensure!(observed.path == path, "unexpected path: {}", observed.path);
            }
            timeout(WAIT, origin_task).await???;
            fixture.stop().await?;
        }
        Ok(())
    }).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_http_sequential_requests_release_small_session_budgets() -> Result<()> {
    bounded(async {
        for quic in [false, true] {
            for fast_path in [false, true] {
                let charge = if fast_path {
                    lantao_proxy::resources::DIRECT_SESSION_CHARGE
                } else {
                    lantao_proxy::resources::session_charge(wire::WINDOW)
                };
                let mut fixture = Fixture::start(Options {
                    fast_path,
                    client_budget: Some(charge * 8),
                    server_budget: Some(charge * 8),
                    ..Options::only(quic)
                }).await?;
                let (address, mut observations, accepts, origin_task) = origin(24, b"ok").await?;
                let mut socket = TcpStream::connect(&fixture.cfg.socks_listen).await?;
                for i in 0..24 {
                    let connection = if i == 23 { "close" } else { "keep-alive" };
                    let request = format!("GET http://{address}/{i} HTTP/1.1\r\nHost: {address}\r\nConnection: {connection}\r\n\r\n");
                    socket.write_all(request.as_bytes()).await?;
                    ensure!(response(&mut socket).await.with_context(|| format!("quic={quic}, fast_path={fast_path}, request={i}"))? == b"ok", "wrong HTTP response");
                    let observed = observations.recv().await.context("missing origin request")?;
                    ensure!(observed.path == format!("/{i}"), "wrong request order");
                }
                ensure!(socket.read(&mut [0]).await? == 0, "last response did not close");
                ensure!(accepts.load(Ordering::SeqCst) == 1, "sequential requests opened {} origin connections", accepts.load(Ordering::SeqCst));
                timeout(WAIT, origin_task).await???;
                fixture.wait_status(|status| {
                    status["active_tcp_sessions"] == 0 && status["session_budget"]["reserved_bytes"] == 0
                }).await?;
                fixture.stop().await?;
            }
        }
        Ok(())
    }).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_expect_continue_streams_a_large_request_body() -> Result<()> {
    bounded(async {
        for quic in [false, true] {
            for fast_path in [false, true] {
                let mut fixture = Fixture::start(Options { fast_path, ..Options::only(quic) }).await?;
                let (address, mut observations, _accepts, origin_task) = origin(1, b"done").await?;
                let body = payload(512 * 1024 + 17);
                let mut socket = TcpStream::connect(&fixture.cfg.socks_listen).await?;
                let request = format!("POST http://{address}/upload HTTP/1.1\r\nHost: {address}\r\nExpect: 100-continue\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                socket.write_all(request.as_bytes()).await?;
                let interim = response_head(&mut socket).await?;
                ensure!(interim.starts_with(b"HTTP/1.1 100 Continue\r\n"), "missing 100 Continue");
                socket.write_all(&body).await?;
                ensure!(response(&mut socket).await? == b"done", "wrong upload response");
                let observed = observations.recv().await.context("missing upload")?;
                ensure!(observed.body == body[..], "streamed upload was truncated");
                timeout(WAIT, origin_task).await???;
                fixture.stop().await?;
            }
        }
        Ok(())
    }).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_http_response_releases_session_and_allows_next_request() -> Result<()> {
    bounded(async {
        for quic in [false, true] {
            for fast_path in [false, true] {
                let charge = if fast_path {
                    lantao_proxy::resources::DIRECT_SESSION_CHARGE
                } else {
                    lantao_proxy::resources::session_charge(256 * 1024)
                };
                let mut fixture = Fixture::start(Options {
                    fast_path,
                    client_budget: Some(charge * 2),
                    server_budget: Some(charge * 2),
                    ..Options::only(quic)
                }).await?;
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let address = listener.local_addr()?;
                let (abandoned_tx, abandoned_rx) = oneshot::channel();
                let origin_task = tokio::spawn(async move {
                    let (mut socket, _) = listener.accept().await?;
                    let _ = response_head(&mut socket).await?;
                    socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16777217\r\n\r\nx").await?;
                    abandoned_rx.await?;
                    let (mut reader, mut writer) = socket.into_split();
                    let closed = async {
                        // Cancellation may propagate as FIN or RST. Either must
                        // reclaim this target, even while its response is active.
                        let _ = reader.read_to_end(&mut Vec::new()).await;
                        Ok::<_, anyhow::Error>(())
                    };
                    let produce = async {
                        let block = vec![b'x'; 64 * 1024];
                        for _ in 0..256 {
                            if writer.write_all(&block).await.is_err() {
                                return Ok::<_, anyhow::Error>(());
                            }
                        }
                        std::future::pending::<Result<()>>().await
                    };
                    tokio::select! {
                        result = closed => result,
                        result = produce => result,
                    }
                });
                let mut socket = TcpStream::connect(&fixture.cfg.socks_listen).await?;
                socket.write_all(format!("GET http://{address}/large HTTP/1.1\r\nHost: {address}\r\n\r\n").as_bytes()).await?;
                ensure!(response_head(&mut socket).await?.starts_with(b"HTTP/1.1 200"));
                ensure!(socket.read_u8().await? == b'x');
                drop(socket);
                let _ = abandoned_tx.send(());
                timeout(WAIT, origin_task).await.context("abandoned HTTP target was retained")???;
                fixture.wait_status(|status| {
                    status["active_tcp_sessions"] == 0 && status["session_budget"]["reserved_bytes"] == 0
                }).await?;
                let (next, mut observed, _accepts, next_task) = origin(1, b"ok").await?;
                let mut socket = TcpStream::connect(&fixture.cfg.socks_listen).await?;
                socket.write_all(format!("GET http://{next}/next HTTP/1.1\r\nHost: {next}\r\nConnection: close\r\n\r\n").as_bytes()).await?;
                ensure!(response(&mut socket).await? == b"ok");
                ensure!(observed.recv().await.context("next HTTP request rejected")?.path == "/next");
                ensure!(socket.read(&mut [0]).await? == 0);
                timeout(WAIT, next_task).await???;
                fixture.stop().await?;
            }
        }
        Ok(())
    }).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipelined_http_requests_route_each_target_and_bound_each_body() -> Result<()> {
    bounded(async {
        for quic in [false, true] {
            for fast_path in [false, true] {
                let mut fixture = Fixture::start(Options { fast_path, ..Options::only(quic) }).await?;
                let (first, mut first_rx, first_accepts, first_task) = origin(2, b"alpha").await?;
                let (second, mut second_rx, second_accepts, second_task) = origin(1, b"beta").await?;
                let body = b"body\r\nGET http://wrong.invalid/ HTTP/1.1\r\n\r\n";
                let mut request = format!(
                    "GET http://{first}/one HTTP/1.1\r\nHost: wrong.invalid\r\nProxy-Authorization: Basic synthetic\r\nConnection: x-private-hop\r\nX-Private-Hop: secret\r\n\r\n\
                     POST http://{second}/two HTTP/1.1\r\nHost: {second}\r\nProxy-Authorization: Basic synthetic\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                ).into_bytes();
                request.extend_from_slice(body);
                request.extend_from_slice(format!(
                    "POST http://{first}/three HTTP/1.1\r\nHost: {first}\r\nProxy-Authorization: Basic synthetic\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                ).as_bytes());
                let mut socket = TcpStream::connect(&fixture.cfg.socks_listen).await?;
                socket.write_all(&request).await?;
                ensure!(response(&mut socket).await? == b"alpha", "first response mismatch");
                ensure!(response(&mut socket).await? == b"beta", "second response mismatch");
                ensure!(response(&mut socket).await? == b"alpha", "third response mismatch");
                ensure!(socket.read(&mut [0]).await? == 0, "Connection: close was ignored");
                let one = first_rx.recv().await.context("missing first request")?;
                let three = first_rx.recv().await.context("missing third request")?;
                let two = second_rx.recv().await.context("missing second request")?;
                ensure!(one.path == "/one" && one.host == first.to_string() && one.body.is_empty(), "incorrect first request: {one:?}");
                ensure!(two.path == "/two" && two.host == second.to_string() && two.body == body[..], "incorrect second request: {two:?}");
                ensure!(three.path == "/three" && three.body == b"hello world"[..], "incorrect third request: {three:?}");
                for observed in [&one, &two, &three] {
                    ensure!(!observed.proxy_auth && !observed.hop_header, "proxy-only header reached origin: {observed:?}");
                }
                // Pipelined requests may arrive before the previous response
                // body returns its connection to the pool, so the first origin
                // uses one or two connections; it must never use one per request.
                ensure!(
                    first_accepts.load(Ordering::SeqCst) <= 2,
                    "first origin opened {} connections",
                    first_accepts.load(Ordering::SeqCst)
                );
                ensure!(
                    second_accepts.load(Ordering::SeqCst) == 1,
                    "second origin opened {} connections",
                    second_accepts.load(Ordering::SeqCst)
                );
                timeout(WAIT, first_task).await.context("first origin did not close")???;
                timeout(WAIT, second_task).await.context("second origin did not close")???;
                fixture.wait_status(|status| status["active_tcp_sessions"] == 0).await?;
                fixture.stop().await?;
            }
        }
        Ok(())
    }).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_close_responses_are_not_returned_to_the_upstream_pool() -> Result<()> {
    bounded(async {
        for fast_path in [false, true] {
            let mut fixture = Fixture::start(Options { fast_path, ..Options::only(false) }).await?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let accepts = Arc::new(AtomicUsize::new(0));
            let accepts_task = accepts.clone();
            let (tx, mut seen) = mpsc::channel(2);
            let origin_task = tokio::spawn(async move {
                for _ in 0..2 {
                    let (socket, _) = listener.accept().await?;
                    accepts_task.fetch_add(1, Ordering::SeqCst);
                    let tx = tx.clone();
                    let service = service_fn(move |request: Request<Incoming>| {
                        let tx = tx.clone();
                        async move {
                            tx.send(request.uri().to_string()).await?;
                            let mut response = Response::new(Full::new(Bytes::from_static(b"ok")));
                            response.headers_mut().insert(
                                hyper::header::CONNECTION,
                                hyper::header::HeaderValue::from_static("close"),
                            );
                            Ok::<_, anyhow::Error>(response)
                        }
                    });
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service)
                        .await?;
                }
                Ok::<(), anyhow::Error>(())
            });
            let mut socket = TcpStream::connect(&fixture.cfg.socks_listen).await?;
            for i in 0..2 {
                let connection = if i == 1 { "close" } else { "keep-alive" };
                let request = format!("GET http://{address}/{i} HTTP/1.1\r\nHost: {address}\r\nConnection: {connection}\r\n\r\n");
                socket.write_all(request.as_bytes()).await?;
                ensure!(response(&mut socket).await? == b"ok");
                ensure!(seen.recv().await.context("missing origin request")? == format!("/{i}"));
            }
            ensure!(socket.read(&mut [0]).await? == 0, "local connection did not close");
            ensure!(
                accepts.load(Ordering::SeqCst) == 2,
                "Connection: close response was pooled: {} origin connections",
                accepts.load(Ordering::SeqCst)
            );
            timeout(WAIT, origin_task).await???;
            fixture.stop().await?;
        }
        Ok(())
    }).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_pooled_upstream_connection_expires_while_origin_stays_open() -> Result<()> {
    bounded(async {
        let mut fixture = Fixture::start(Options::only(false)).await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let origin_task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await?;
            let service = service_fn(|_request: Request<Incoming>| async {
                Ok::<_, anyhow::Error>(Response::new(Full::new(Bytes::from_static(b"ok"))))
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(socket), service)
                .await;
            Ok::<(), anyhow::Error>(())
        });
        let mut socket = TcpStream::connect(&fixture.cfg.socks_listen).await?;
        let request = format!("GET http://{address}/idle HTTP/1.1\r\nHost: {address}\r\nConnection: keep-alive\r\n\r\n");
        socket.write_all(request.as_bytes()).await?;
        ensure!(response(&mut socket).await? == b"ok");
        // The completed request leaves one idle pooled upstream session.
        fixture.wait_status(|status| status["active_tcp_sessions"] == 1).await?;
        // The idle lease expires even without another request, releasing the
        // session and admission credit while the downstream socket stays open.
        fixture
            .wait_status(|status| {
                status["active_tcp_sessions"] == 0
                    && status["session_budget"]["reserved_bytes"] == 0
            })
            .await?;
        timeout(WAIT, origin_task).await???;
        drop(socket);
        fixture.stop().await?;
        Ok(())
    }).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_exhaustion_evicts_idle_upstream_pool_before_rejecting() -> Result<()> {
    bounded(async {
        let charge = lantao_proxy::resources::DIRECT_SESSION_CHARGE;
        let mut fixture = Fixture::start(Options {
            fast_path: true,
            client_budget: Some(charge),
            server_budget: Some(charge * 2),
            ..Options::only(false)
        })
        .await?;
        let (first, mut first_rx, _first_accepts, first_task) = origin(2, b"alpha").await?;
        let (second, mut second_rx, _second_accepts, second_task) = origin(1, b"beta").await?;
        let mut socket = TcpStream::connect(&fixture.cfg.socks_listen).await?;
        for i in 0..2 {
            let request = format!("GET http://{first}/{i} HTTP/1.1\r\nHost: {first}\r\nConnection: keep-alive\r\n\r\n");
            socket.write_all(request.as_bytes()).await?;
            ensure!(response(&mut socket).await? == b"alpha");
            ensure!(first_rx.recv().await.context("missing first request")?.path == format!("/{i}"));
        }
        // The idle pooled connection holds the only admission charge; a
        // request to another origin must evict it rather than return 503.
        let request = format!("GET http://{second}/other HTTP/1.1\r\nHost: {second}\r\nConnection: close\r\n\r\n");
        socket.write_all(request.as_bytes()).await?;
        ensure!(response(&mut socket).await? == b"beta", "budget pressure did not evict the idle pool");
        ensure!(second_rx.recv().await.context("missing second request")?.path == "/other");
        ensure!(socket.read(&mut [0]).await? == 0, "local connection did not close");
        timeout(WAIT, first_task).await???;
        timeout(WAIT, second_task).await???;
        fixture.stop().await?;
        Ok(())
    }).await
}
