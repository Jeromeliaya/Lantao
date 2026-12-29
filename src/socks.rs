use crate::{
    client::{self, Hub},
    config::ClientConfig,
    core::Peer,
    transport::ClientTransport,
};
use anyhow::{ensure, Context, Result};
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    time::{timeout, timeout_at, Instant},
};

const INBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const HTTP_UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const HTTP_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const HTTP_BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";

struct PrependReadStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrependReadStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrependReadStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let remaining = &this.prefix[this.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrependReadStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub async fn handle(
    socket: TcpStream,
    transport: Arc<ClientTransport>,
    cfg: Arc<ClientConfig>,
    hub: Hub,
) -> Result<()> {
    handle_with_handshake_timeout(socket, transport, cfg, hub, INBOUND_HANDSHAKE_TIMEOUT).await
}

/// One deadline covers protocol peek plus the whole SOCKS5 greeting/request
/// (or HTTP header) phase, so a slow-drip local client cannot hold a task
/// indefinitely. Established sessions are not bounded by it.
async fn handle_with_handshake_timeout(
    socket: TcpStream,
    transport: Arc<ClientTransport>,
    cfg: Arc<ClientConfig>,
    hub: Hub,
    handshake_timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + handshake_timeout;
    let mut first = [0u8; 1];
    let n = match timeout_at(deadline, socket.peek(&mut first)).await {
        Ok(Ok(n)) => n,
        Ok(Err(err)) => return Err(err).context("peek inbound protocol byte"),
        Err(_) => {
            tracing::debug!("local proxy connection closed idle before request");
            return Ok(());
        }
    };
    if n == 0 {
        tracing::debug!("local proxy connection closed before request");
        return Ok(());
    }
    match first[0] {
        0x05 => handle_socks5(socket, transport, cfg, hub, deadline).await,
        b'A'..=b'Z' => handle_http(socket, transport, cfg, hub, deadline).await,
        other => anyhow::bail!("unsupported inbound protocol byte: 0x{other:02x}"),
    }
}

enum SocksHandshake {
    Connect {
        socket: TcpStream,
        target: String,
        reservation: crate::resources::Reservation,
    },
    UdpAssociate {
        socket: TcpStream,
        udp: tokio::net::UdpSocket,
    },
}

async fn handle_socks5(
    socket: TcpStream,
    transport: Arc<ClientTransport>,
    cfg: Arc<ClientConfig>,
    hub: Hub,
    deadline: Instant,
) -> Result<()> {
    let handshake = timeout_at(deadline, socks_handshake(socket, &transport))
        .await
        .context("SOCKS5 handshake timeout")??;
    match handshake {
        SocksHandshake::Connect {
            socket,
            target,
            reservation,
        } => {
            if cfg.fast_path {
                return client::start_direct_session_reserved(
                    socket,
                    target,
                    transport,
                    cfg,
                    hub,
                    reservation,
                )
                .await;
            }
            let peer = Peer::start_with_config_and_reservation(
                socket,
                client::core_config(&cfg),
                Arc::new(reservation),
            );
            if let Err(e) =
                client::start_tcp_session(peer.clone(), target, transport, cfg, hub).await
            {
                peer.cancel.cancel();
                return Err(e).context("open proxy TCP session");
            }
            Ok(())
        }
        SocksHandshake::UdpAssociate { socket, udp } => {
            client::run_udp_association(socket, udp, transport, cfg, hub).await
        }
    }
}

async fn socks_handshake(
    mut socket: TcpStream,
    transport: &ClientTransport,
) -> Result<SocksHandshake> {
    let mut head = [0u8; 2];
    socket.read_exact(&mut head).await?;
    ensure!(head[0] == 5, "unsupported SOCKS version");
    let n = head[1] as usize;
    ensure!(n > 0, "empty SOCKS method list");
    let mut methods = vec![0; n];
    socket.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        socket.write_all(&[5, 0xff]).await?;
        anyhow::bail!("SOCKS no-auth method was not offered");
    }
    socket.write_all(&[5, 0]).await?;
    let mut request = [0u8; 4];
    socket.read_exact(&mut request).await?;
    ensure!(request[0] == 5, "invalid SOCKS request version");
    ensure!(request[2] == 0, "invalid SOCKS reserved field");
    match request[1] {
        1 => {
            validate_atyp(&mut socket, request[3]).await?;
            let host = read_host(&mut socket, request[3]).await?;
            let mut port = [0; 2];
            socket.read_exact(&mut port).await?;
            let port = u16::from_be_bytes(port);
            if port == 0 {
                reply(&mut socket, 1).await?;
                anyhow::bail!("SOCKS target port is zero");
            }
            let target = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            let reservation = match transport.reserve_session() {
                Ok(reservation) => reservation,
                Err(error) => {
                    let _ = timeout(Duration::from_millis(250), reply(&mut socket, 1)).await;
                    return Err(error);
                }
            };
            reply(&mut socket, 0).await?;
            Ok(SocksHandshake::Connect {
                socket,
                target,
                reservation,
            })
        }
        3 => {
            validate_atyp(&mut socket, request[3]).await?;
            discard_address(&mut socket, request[3]).await?;
            let mut port = [0; 2];
            socket.read_exact(&mut port).await?;
            let local_ip = socket.local_addr()?.ip();
            let udp = tokio::net::UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?;
            Ok(SocksHandshake::UdpAssociate { socket, udp })
        }
        _ => reject_command(&mut socket).await,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum HttpRequest {
    Connect { target: String, trailing: Vec<u8> },
    Plain { target: String, rewritten: Vec<u8> },
}

async fn handle_http(
    mut socket: TcpStream,
    transport: Arc<ClientTransport>,
    cfg: Arc<ClientConfig>,
    hub: Hub,
    deadline: Instant,
) -> Result<()> {
    let (request, reservation, original) =
        prepare_http_request(&mut socket, || transport.reserve_session(), deadline).await?;
    let (target, stream) = match request {
        HttpRequest::Connect { target, trailing } => {
            (target, PrependReadStream::new(trailing, socket))
        }
        HttpRequest::Plain { target, .. } => {
            return crate::http_proxy::serve(
                PrependReadStream::new(original, socket),
                target,
                reservation,
                transport,
                cfg,
                hub,
            )
            .await;
        }
    };
    if cfg.fast_path {
        return client::start_direct_session_reserved(
            stream,
            target,
            transport,
            cfg,
            hub,
            reservation,
        )
        .await;
    }
    let peer = Peer::start_with_config_and_reservation(
        stream,
        client::core_config(&cfg),
        Arc::new(reservation),
    );
    if let Err(e) = client::start_tcp_session(peer.clone(), target, transport, cfg, hub).await {
        peer.cancel.cancel();
        return Err(e).context("open proxy TCP session");
    }
    Ok(())
}

async fn prepare_http_request<S, F>(
    socket: &mut S,
    reserve: F,
    deadline: Instant,
) -> Result<(HttpRequest, crate::resources::Reservation, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce() -> Result<crate::resources::Reservation>,
{
    let (head, trailing) = match read_http_head(socket, deadline).await {
        Ok(parts) => parts,
        Err(error) => {
            send_http_bad_request(socket).await;
            return Err(error);
        }
    };
    // The HTTP driver must see the original Connection/Expect headers and the
    // absolute URI. Only the CONNECT tunnel uses the already-parsed prefix.
    let mut original = Vec::with_capacity(head.len() + 4 + trailing.len());
    original.extend_from_slice(&head);
    original.extend_from_slice(b"\r\n\r\n");
    original.extend_from_slice(&trailing);
    let parsed = match parse_http_request(&head, trailing) {
        Ok(parsed) => parsed,
        Err(error) => {
            send_http_bad_request(socket).await;
            return Err(error);
        }
    };
    let reservation = match reserve() {
        Ok(reservation) => reservation,
        Err(error) => {
            let _ = timeout(Duration::from_millis(250), async {
                socket.write_all(HTTP_UNAVAILABLE).await?;
                socket.flush().await
            })
            .await;
            return Err(error);
        }
    };
    if matches!(parsed, HttpRequest::Connect { .. }) {
        socket.write_all(HTTP_ESTABLISHED).await?;
        socket.flush().await?;
    }
    Ok((parsed, reservation, original))
}

#[cfg(test)]
async fn prepare_http_inbound<S, F>(
    socket: &mut S,
    reserve: F,
    deadline: Instant,
) -> Result<(String, Vec<u8>, crate::resources::Reservation)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce() -> Result<crate::resources::Reservation>,
{
    let (request, reservation, _) = prepare_http_request(socket, reserve, deadline).await?;
    let (HttpRequest::Connect {
        target,
        trailing: bytes,
    }
    | HttpRequest::Plain {
        target,
        rewritten: bytes,
    }) = request;
    Ok((target, bytes, reservation))
}

async fn send_http_bad_request<W: AsyncWrite + Unpin>(writer: &mut W) {
    let _ = timeout(Duration::from_millis(250), async {
        writer.write_all(HTTP_BAD_REQUEST).await?;
        writer.flush().await
    })
    .await;
}

fn find_header_end(buf: &[u8], start: usize) -> Option<usize> {
    buf.get(start..)?
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|offset| start + offset)
}

async fn read_http_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    deadline: Instant,
) -> Result<(Vec<u8>, Vec<u8>)> {
    timeout_at(deadline, async {
        let mut buf = Vec::with_capacity(1024);
        let mut scratch = [0u8; 4096];
        loop {
            let remaining = MAX_HTTP_HEADER_BYTES.saturating_sub(buf.len());
            ensure!(remaining > 0, "HTTP request header exceeds 16 KiB limit");
            let to_read = remaining.min(scratch.len());
            let n = reader
                .read(&mut scratch[..to_read])
                .await
                .context("read HTTP request header")?;
            ensure!(n > 0, "unexpected EOF while reading HTTP request header");
            let prev_len = buf.len();
            buf.extend_from_slice(&scratch[..n]);
            let search_start = prev_len.saturating_sub(3);
            if let Some(end) = find_header_end(&buf, search_start) {
                let trailing = buf.split_off(end + 4);
                buf.truncate(end);
                return Ok((buf, trailing));
            }
            ensure!(
                buf.len() < MAX_HTTP_HEADER_BYTES,
                "HTTP request header exceeds 16 KiB limit"
            );
        }
    })
    .await
    .context("HTTP request header timeout")?
}

fn parse_http_request(head: &[u8], trailing: Vec<u8>) -> Result<HttpRequest> {
    let head_str = std::str::from_utf8(head).context("HTTP request header is not valid UTF-8")?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().context("empty HTTP request")?;
    ensure!(!request_line.is_empty(), "empty HTTP request line");
    ensure!(
        !request_line.contains(['\r', '\n', '\0']),
        "invalid control character in HTTP request line"
    );

    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().context("missing HTTP request target")?;
    let version = parts.next().context("missing HTTP version")?;
    ensure!(parts.next().is_none(), "malformed HTTP request line");
    ensure!(
        !method.is_empty()
            && method.as_bytes()[0].is_ascii_uppercase()
            && method
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')),
        "invalid HTTP method"
    );
    ensure!(
        !raw_target.is_empty()
            && !raw_target
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control()),
        "invalid HTTP request target"
    );
    ensure!(
        version == "HTTP/1.1" || version == "HTTP/1.0",
        "unsupported HTTP version: {version}"
    );

    let mut headers: Vec<(&str, &str, &str)> = Vec::new();
    for line in lines {
        ensure!(!line.is_empty(), "unexpected empty HTTP header line");
        ensure!(
            !line.contains(['\r', '\n', '\0']),
            "invalid control character in HTTP header"
        );
        let (name, value) = line.split_once(':').context("malformed HTTP header line")?;
        ensure!(
            !name.is_empty()
                && !name
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control()),
            "invalid HTTP header name"
        );
        headers.push((name, value.trim(), line));
    }

    if method == "CONNECT" {
        let target = parse_authority(raw_target, None)?;
        return Ok(HttpRequest::Connect { target, trailing });
    }

    let (target, origin_path) = if raw_target
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        let rest = &raw_target[7..];
        let (authority, origin_path) = match rest.find(['/', '?']) {
            Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], rest[idx..].to_owned()),
            Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
            None => (rest, "/".to_owned()),
        };
        (parse_authority(authority, Some(80))?, origin_path)
    } else if raw_target.starts_with('/') || (method == "OPTIONS" && raw_target == "*") {
        let mut host_header = None;
        for &(name, value, _) in &headers {
            if name.eq_ignore_ascii_case("host") {
                ensure!(host_header.is_none(), "duplicate Host header");
                host_header = Some(value);
            }
        }
        let host = host_header.context("missing Host header for origin-form HTTP request")?;
        (parse_authority(host, Some(80))?, raw_target.to_owned())
    } else {
        anyhow::bail!("unsupported HTTP proxy target: {raw_target}");
    };

    let mut rewritten = Vec::with_capacity(head.len() + 4 + trailing.len());
    rewritten.extend_from_slice(method.as_bytes());
    rewritten.push(b' ');
    rewritten.extend_from_slice(origin_path.as_bytes());
    rewritten.push(b' ');
    rewritten.extend_from_slice(version.as_bytes());
    rewritten.extend_from_slice(b"\r\n");
    let chunked = request_uses_chunked_transfer_encoding(&headers)?;
    let connection_tokens = connection_header_tokens(&headers);
    for &(name, _, raw_line) in &headers {
        // The request body is forwarded verbatim (only the head is rewritten),
        // so message framing must never change. End-to-end framing/authority
        // headers and a chunked Transfer-Encoding header are therefore kept
        // even when a malicious Connection header names them; removing them
        // would desynchronise the origin's view of the message boundary.
        if !should_forward_header(name, &connection_tokens, chunked) {
            continue;
        }
        rewritten.extend_from_slice(raw_line.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"\r\n");
    rewritten.extend_from_slice(&trailing);

    Ok(HttpRequest::Plain { target, rewritten })
}

/// Returns whether the request body is framed with `Transfer-Encoding:
/// chunked`. Only chunked framing is supported because the raw body is
/// tunnelled without decoding; any other transfer coding is rejected rather
/// than silently stripped, which would break the message boundary.
pub(crate) fn request_uses_chunked_transfer_encoding(
    headers: &[(&str, &str, &str)],
) -> Result<bool> {
    let mut transfer_codings = Vec::new();
    for &(name, value, _) in headers {
        if !name.eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        for coding in value.split(',') {
            let coding = coding.trim_matches([' ', '\t']);
            ensure!(!coding.is_empty(), "empty Transfer-Encoding coding");
            transfer_codings.push(coding);
        }
    }
    if transfer_codings.is_empty() {
        return Ok(false);
    }
    ensure!(
        transfer_codings.len() == 1 && transfer_codings[0].eq_ignore_ascii_case("chunked"),
        "unsupported Transfer-Encoding: only chunked request bodies are supported"
    );
    ensure!(
        !headers
            .iter()
            .any(|(name, _, _)| name.eq_ignore_ascii_case("content-length")),
        "ambiguous request body framing: both Transfer-Encoding and Content-Length"
    );
    Ok(true)
}

/// Extracts the comma-separated, case-insensitive header names listed by all
/// `Connection` headers.
pub(crate) fn connection_header_tokens(headers: &[(&str, &str, &str)]) -> Vec<String> {
    let mut tokens = Vec::new();
    for &(name, value, _) in headers {
        if !name.eq_ignore_ascii_case("connection") {
            continue;
        }
        for token in value.split(',') {
            let token = token.trim_matches([' ', '\t']);
            if !token.is_empty() {
                tokens.push(token.to_ascii_lowercase());
            }
        }
    }
    tokens
}

/// Decides whether a request header should be forwarded to the origin.
///
/// Proxy-specific and HTTP/1.1 hop-by-hop headers are stripped. Fields named
/// by `Connection` are stripped too, except for the framing/authority headers
/// listed above and a validated chunked `Transfer-Encoding`, which are kept so
/// the verbatim body remains correctly delimited. `Connection` itself is always
/// stripped.
pub(crate) fn should_forward_header(
    name: &str,
    connection_tokens: &[String],
    chunked: bool,
) -> bool {
    if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("content-length") {
        return true;
    }
    if name.eq_ignore_ascii_case("transfer-encoding") {
        return chunked;
    }
    if name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("upgrade")
    {
        return false;
    }
    !connection_tokens
        .iter()
        .any(|token| name.eq_ignore_ascii_case(token))
}

pub(crate) fn parse_authority(authority: &str, default_port: Option<u16>) -> Result<String> {
    ensure!(!authority.is_empty(), "empty target authority");
    ensure!(
        !authority.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'/' | b'?' | b'#' | b'@')
        }),
        "invalid character in target authority"
    );
    let (host, port, is_ipv6) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .context("unclosed IPv6 bracket in target")?;
        host.parse::<std::net::Ipv6Addr>()
            .context("invalid IPv6 address in target")?;
        let port = if after.is_empty() {
            default_port.context("missing target port")?
        } else {
            let port_str = after
                .strip_prefix(':')
                .context("unexpected characters after IPv6 bracket")?;
            parse_nonzero_port(port_str)?
        };
        (host, port, true)
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        ensure!(!host.contains(':'), "IPv6 target must be bracketed");
        ensure!(
            !host.is_empty() && !host.contains(['[', ']']),
            "invalid target host"
        );
        let port = parse_nonzero_port(port_str)?;
        (host, port, false)
    } else {
        ensure!(!authority.contains(['[', ']']), "invalid target host");
        let port = default_port.context("missing target port")?;
        (authority, port, false)
    };
    if is_ipv6 {
        Ok(format!("[{host}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

fn parse_nonzero_port(port_str: &str) -> Result<u16> {
    ensure!(
        !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()),
        "invalid target port"
    );
    let port: u16 = port_str.parse().context("invalid target port")?;
    ensure!(port > 0, "target port must be nonzero");
    Ok(port)
}

fn supported_atyp(atyp: u8) -> bool {
    matches!(atyp, 1 | 3 | 4)
}

async fn validate_atyp(socket: &mut TcpStream, atyp: u8) -> Result<()> {
    if !supported_atyp(atyp) {
        return reject_unsupported_atyp(socket).await;
    }
    Ok(())
}

async fn reject_unsupported_atyp(socket: &mut TcpStream) -> Result<()> {
    reply(socket, 8).await?;
    anyhow::bail!("unsupported SOCKS address type")
}

async fn reject_command(socket: &mut TcpStream) -> Result<SocksHandshake> {
    reply(socket, 7).await?;
    anyhow::bail!("unsupported SOCKS command")
}

async fn read_host(socket: &mut TcpStream, atyp: u8) -> Result<String> {
    Ok(match atyp {
        1 => {
            let mut a = [0; 4];
            socket.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        4 => {
            let mut a = [0; 16];
            socket.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        3 => {
            let mut n = [0];
            socket.read_exact(&mut n).await?;
            ensure!(n[0] > 0, "empty domain name");
            let mut b = vec![0; n[0] as usize];
            socket.read_exact(&mut b).await?;
            String::from_utf8(b).context("SOCKS domain is not UTF-8")?
        }
        _ => anyhow::bail!("unsupported SOCKS address type"),
    })
}
async fn reply(socket: &mut TcpStream, status: u8) -> Result<()> {
    let mut response = vec![5, status, 0];
    match socket.local_addr() {
        Ok(SocketAddr::V4(address)) => {
            response.push(1);
            response.extend_from_slice(&address.ip().octets());
            response.extend_from_slice(&address.port().to_be_bytes());
        }
        Ok(SocketAddr::V6(address)) => {
            response.push(4);
            response.extend_from_slice(&address.ip().octets());
            response.extend_from_slice(&address.port().to_be_bytes());
        }
        Err(_) => response.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0]),
    }
    socket.write_all(&response).await?;
    Ok(())
}
async fn discard_address(socket: &mut TcpStream, atyp: u8) -> Result<()> {
    let n = match atyp {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0];
            socket.read_exact(&mut n).await?;
            ensure!(n[0] > 0, "empty SOCKS domain name");
            n[0] as usize
        }
        _ => anyhow::bail!("unsupported SOCKS address type"),
    };
    let mut address = vec![0; n];
    socket.read_exact(&mut address).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};
    include!("socks_admission_tests.rs");

    #[test]
    fn non_ascii_http_targets_never_panic_at_scheme_boundary() {
        for character in ['é', '中', '🦀'] {
            for prefix_len in 0..12 {
                let path = format!("/{}{character}/tail", "a".repeat(prefix_len));
                let head = format!("GET {path} HTTP/1.1\r\nHost: example.com");
                let request = parse_http_request(head.as_bytes(), Vec::new()).unwrap();
                let HttpRequest::Plain { target, rewritten } = request else {
                    panic!("expected a plain HTTP request");
                };
                assert_eq!(target, "example.com:80");
                assert!(rewritten.starts_with(format!("GET {path} HTTP/1.1\r\n").as_bytes()));
            }
        }
    }

    fn test_deadline() -> Instant {
        Instant::now() + INBOUND_HANDSHAKE_TIMEOUT
    }

    fn test_reservation() -> Result<crate::resources::Reservation> {
        let charge = crate::resources::DIRECT_SESSION_CHARGE;
        crate::resources::MemoryBudget::new(charge).acquire(charge)
    }

    #[tokio::test]
    async fn http_budget_failure_returns_503_without_connect_success() {
        for request in [
            &b"CONNECT example.com:443 HTTP/1.1\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"[..],
        ] {
            let (mut client, mut server) = tcp_pair("127.0.0.1:0").await;
            client.write_all(request).await.unwrap();
            let charge = crate::resources::DIRECT_SESSION_CHARGE;
            let budget = crate::resources::MemoryBudget::new(charge);
            let held = budget.acquire(charge).unwrap();
            assert!(
                prepare_http_inbound(&mut server, || budget.acquire(charge), test_deadline())
                    .await
                    .is_err()
            );
            let mut response = vec![0; HTTP_UNAVAILABLE.len()];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(response, HTTP_UNAVAILABLE);
            assert_eq!(budget.snapshot().reserved_bytes, charge);
            assert_eq!(budget.snapshot().rejected, 1);
            drop(held);
            assert_eq!(budget.snapshot().reserved_bytes, 0);
        }
    }

    #[tokio::test]
    async fn malformed_http_does_not_attempt_admission() {
        let (mut client, mut server) = tcp_pair("127.0.0.1:0").await;
        client.write_all(b"CONNECT\r\n\r\n").await.unwrap();
        assert!(prepare_http_inbound(
            &mut server,
            || panic!("invalid request acquired credits"),
            test_deadline(),
        )
        .await
        .is_err());
        let mut response = vec![0; HTTP_BAD_REQUEST.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, HTTP_BAD_REQUEST);
    }

    async fn tcp_pair(address: &str) -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(address).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, (server, _)) =
            tokio::try_join!(TcpStream::connect(address), listener.accept()).unwrap();
        (client, server)
    }

    async fn assert_reply(address: &str, expected_atyp: u8) {
        let (mut client, mut server) = tcp_pair(address).await;
        let bind = server.local_addr().unwrap();
        reply(&mut server, 0).await.unwrap();
        let mut response = vec![0; if expected_atyp == 1 { 10 } else { 22 }];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[..3], &[5, 0, 0]);
        assert_eq!(response[3], expected_atyp);
        match bind {
            SocketAddr::V4(bind) => {
                assert_eq!(&response[4..8], &bind.ip().octets());
                assert_eq!(&response[8..10], &bind.port().to_be_bytes());
            }
            SocketAddr::V6(bind) => {
                assert_eq!(&response[4..20], &bind.ip().octets());
                assert_eq!(&response[20..22], &bind.port().to_be_bytes());
            }
        }
    }

    #[tokio::test]
    async fn reply_encodes_ipv4_and_ipv6_local_addresses() {
        assert_reply("127.0.0.1:0", 1).await;
        assert_reply("[::1]:0", 4).await;
    }

    #[tokio::test]
    async fn unsupported_atyp_and_command_send_error_replies() {
        let (mut client, mut server) = tcp_pair("127.0.0.1:0").await;
        let rejected = tokio::spawn(async move { validate_atyp(&mut server, 2).await });
        let mut response = [0; 10];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response[1], 8);
        assert_eq!(response[3], 1);
        assert!(rejected.await.unwrap().is_err());

        let (mut client, mut server) = tcp_pair("127.0.0.1:0").await;
        let rejected = tokio::spawn(async move { reject_command(&mut server).await });
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response[1], 7);
        assert_eq!(response[3], 1);
        assert!(rejected.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn prepend_read_stream_drains_prefix_before_inner_and_passes_writes() {
        let (mut client, server) = tcp_pair("127.0.0.1:0").await;
        let mut wrapped = PrependReadStream::new(b"hello ".to_vec(), server);

        client.write_all(b"world!").await.unwrap();
        client.shutdown().await.unwrap();

        let mut out = Vec::new();
        let mut chunk = [0u8; 4];
        loop {
            let n = wrapped.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(out, b"hello world!");

        let (mut client, server) = tcp_pair("127.0.0.1:0").await;
        let mut wrapped = PrependReadStream::new(Vec::new(), server);
        wrapped.write_all(b"reply").await.unwrap();
        wrapped.flush().await.unwrap();
        wrapped.shutdown().await.unwrap();
        let mut reply_buf = Vec::new();
        client.read_to_end(&mut reply_buf).await.unwrap();
        assert_eq!(reply_buf, b"reply");
    }

    #[tokio::test]
    async fn http_connect_sends_200_and_preserves_pipelined_bytes() {
        let (mut client, mut server) = tcp_pair("127.0.0.1:0").await;
        client
            .write_all(
                b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: keep-alive\r\n\r\n\x16\x03\x01hello",
            )
            .await
            .unwrap();

        let (target, prepend, _reservation) =
            prepare_http_inbound(&mut server, test_reservation, test_deadline())
                .await
                .unwrap();
        assert_eq!(target, "example.com:443");
        assert_eq!(prepend, b"\x16\x03\x01hello");

        let mut response = vec![0u8; HTTP_ESTABLISHED.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, HTTP_ESTABLISHED);

        client.write_all(b"-more").await.unwrap();
        client.shutdown().await.unwrap();
        let mut stream = PrependReadStream::new(prepend, server);
        let mut payload = Vec::new();
        stream.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"\x16\x03\x01hello-more");
    }

    #[tokio::test]
    async fn http_connect_supports_ipv6_and_rejects_malformed_requests_with_400() {
        let (mut client, mut server) = tcp_pair("127.0.0.1:0").await;
        client
            .write_all(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n")
            .await
            .unwrap();
        let (target, prepend, _reservation) =
            prepare_http_inbound(&mut server, test_reservation, test_deadline())
                .await
                .unwrap();
        assert_eq!(target, "[::1]:443");
        assert!(prepend.is_empty());
        let mut ok_buf = vec![0u8; HTTP_ESTABLISHED.len()];
        client.read_exact(&mut ok_buf).await.unwrap();
        assert_eq!(ok_buf, HTTP_ESTABLISHED);

        for invalid in [
            &b"CONNECT example.com:0 HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT example.com HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT ::1:443 HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT [::1] HTTP/1.1\r\n\r\n"[..],
            &b"GET ftp://example.com/file HTTP/1.1\r\n\r\n"[..],
            &b"GET /no-host HTTP/1.1\r\nUser-Agent: test\r\n\r\n"[..],
            &b"GET http://example.com/ HTTP/2.0\r\n\r\n"[..],
        ] {
            let (mut client, mut server) = tcp_pair("127.0.0.1:0").await;
            client.write_all(invalid).await.unwrap();
            let err = prepare_http_inbound(&mut server, test_reservation, test_deadline())
                .await
                .unwrap_err();
            assert!(!err.to_string().is_empty());
            let mut resp = vec![0u8; HTTP_BAD_REQUEST.len()];
            client.read_exact(&mut resp).await.unwrap();
            assert_eq!(resp, HTTP_BAD_REQUEST);
        }
    }

    #[test]
    fn plain_http_parsing_rewrites_request_strips_proxy_connection_and_handles_variants() {
        let req = parse_http_request(
            b"GET http://example.com/path/to?a=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\npRoXy-CoNnEcTiOn: close\r\nX-Test: ok",
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            req,
            HttpRequest::Plain {
                target: "example.com:80".into(),
                rewritten: b"GET /path/to?a=1 HTTP/1.1\r\nHost: example.com\r\nX-Test: ok\r\n\r\n"
                    .to_vec(),
            }
        );

        let default_root = parse_http_request(
            b"HEAD http://example.com:8080 HTTP/1.1\r\nHost: example.com:8080",
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            default_root,
            HttpRequest::Plain {
                target: "example.com:8080".into(),
                rewritten: b"HEAD / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n".to_vec(),
            }
        );

        let query_only = parse_http_request(
            b"GET http://example.com?q=otter HTTP/1.0\r\nHost: example.com",
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            query_only,
            HttpRequest::Plain {
                target: "example.com:80".into(),
                rewritten: b"GET /?q=otter HTTP/1.0\r\nHost: example.com\r\n\r\n".to_vec(),
            }
        );

        let ipv6_explicit = parse_http_request(
            b"DELETE http://[::1]:8081/item HTTP/1.1\r\nHost: [::1]:8081",
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            ipv6_explicit,
            HttpRequest::Plain {
                target: "[::1]:8081".into(),
                rewritten: b"DELETE /item HTTP/1.1\r\nHost: [::1]:8081\r\n\r\n".to_vec(),
            }
        );

        let ipv6_default =
            parse_http_request(b"GET http://[::1]/v6 HTTP/1.1\r\nHost: [::1]", Vec::new()).unwrap();
        assert_eq!(
            ipv6_default,
            HttpRequest::Plain {
                target: "[::1]:80".into(),
                rewritten: b"GET /v6 HTTP/1.1\r\nHost: [::1]\r\n\r\n".to_vec(),
            }
        );

        let origin_form = parse_http_request(
            b"GET /status HTTP/1.1\r\nHost: service.local:9000\r\nProxy-Connection: keep-alive",
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            origin_form,
            HttpRequest::Plain {
                target: "service.local:9000".into(),
                rewritten: b"GET /status HTTP/1.1\r\nHost: service.local:9000\r\n\r\n".to_vec(),
            }
        );

        let origin_default_port =
            parse_http_request(b"OPTIONS / HTTP/1.1\r\nHost: service.local", Vec::new()).unwrap();
        assert_eq!(
            origin_default_port,
            HttpRequest::Plain {
                target: "service.local:80".into(),
                rewritten: b"OPTIONS / HTTP/1.1\r\nHost: service.local\r\n\r\n".to_vec(),
            }
        );
    }

    #[test]
    fn plain_http_strips_proxy_and_hop_by_hop_headers_but_keeps_end_to_end_headers() {
        let req = parse_http_request(
            b"POST http://example.com/upload HTTP/1.1\r\n\
Host: example.com\r\n\
Proxy-Authorization: Basic c2VjcmV0\r\n\
Proxy-Connection: keep-alive\r\n\
Proxy-Authenticate: Basic realm=\"proxy\"\r\n\
Keep-Alive: timeout=5\r\n\
TE: trailers\r\n\
Trailer: X-Checksum\r\n\
Upgrade: websocket\r\n\
Connection: keep-alive, X-Hop\r\n\
X-Hop: secret\r\n\
X-End-To-End: value\r\n\
Content-Type: application/json\r\n\
Content-Length: 2",
            b"{}".to_vec(),
        )
        .unwrap();
        assert_eq!(
            req,
            HttpRequest::Plain {
                target: "example.com:80".into(),
                rewritten: b"POST /upload HTTP/1.1\r\n\
Host: example.com\r\n\
X-End-To-End: value\r\n\
Content-Type: application/json\r\n\
Content-Length: 2\r\n\
\r\n\
{}"
                .to_vec(),
            }
        );
    }

    #[test]
    fn plain_http_connection_tokens_are_case_insensitive_and_split_on_commas() {
        let req = parse_http_request(
            b"GET http://example.com/ HTTP/1.1\r\n\
Connection: Keep-Alive,  X-Hop ,\tX-Second\r\n\
connection: x-hop\r\n\
X-HOP: secret\r\n\
x-Second: secret\r\n\
Proxy-Authorization: Basic c2VjcmV0\r\n\
X-Keep: yes",
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            req,
            HttpRequest::Plain {
                target: "example.com:80".into(),
                rewritten: b"GET / HTTP/1.1\r\nX-Keep: yes\r\n\r\n".to_vec(),
            }
        );
    }

    #[test]
    fn plain_http_chunked_post_keeps_transfer_encoding_and_body() {
        let body = b"5\r\nhello\r\n0\r\n\r\n".to_vec();
        let req = parse_http_request(
            b"POST http://example.com/upload HTTP/1.1\r\n\
Host: example.com\r\n\
Transfer-Encoding: chunked\r\n\
Connection: keep-alive\r\n\
Proxy-Authorization: Basic c2VjcmV0",
            body.clone(),
        )
        .unwrap();
        assert_eq!(
            req,
            HttpRequest::Plain {
                target: "example.com:80".into(),
                rewritten: [
                    b"POST /upload HTTP/1.1\r\n\
Host: example.com\r\n\
Transfer-Encoding: chunked\r\n\
\r\n"
                        .as_slice(),
                    &body,
                ]
                .concat(),
            }
        );
    }

    #[test]
    fn plain_http_connection_naming_transfer_encoding_keeps_chunked_framing() {
        // A malicious `Connection: transfer-encoding` asks us to remove the
        // header that delimits the chunked body. Since the body is forwarded
        // verbatim, dropping Transfer-Encoding would corrupt the message
        // boundary, so the safe choice is to drop Connection and keep
        // Transfer-Encoding: chunked (plus the untouched body).
        let body = b"3\r\nabc\r\n0\r\n\r\n".to_vec();
        let req = parse_http_request(
            b"POST http://example.com/upload HTTP/1.1\r\n\
Host: example.com\r\n\
Connection: keep-alive, transfer-encoding\r\n\
Transfer-Encoding: chunked",
            body.clone(),
        )
        .unwrap();
        assert_eq!(
            req,
            HttpRequest::Plain {
                target: "example.com:80".into(),
                rewritten: [
                    b"POST /upload HTTP/1.1\r\n\
Host: example.com\r\n\
Transfer-Encoding: chunked\r\n\
\r\n"
                        .as_slice(),
                    &body,
                ]
                .concat(),
            }
        );
    }

    #[test]
    fn plain_http_connection_naming_content_length_keeps_body_framing() {
        let req = parse_http_request(
            b"POST http://example.com/ HTTP/1.1\r\n\
Host: example.com\r\n\
Connection: content-length\r\n\
Content-Length: 2",
            b"{}".to_vec(),
        )
        .unwrap();
        assert_eq!(
            req,
            HttpRequest::Plain {
                target: "example.com:80".into(),
                rewritten: b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\n\r\n{}"
                    .to_vec(),
            }
        );
    }

    #[test]
    fn plain_http_rejects_non_chunked_transfer_encoding() {
        assert!(parse_http_request(
            b"POST http://example.com/ HTTP/1.1\r\n\
Host: example.com\r\n\
Transfer-Encoding: gzip",
            Vec::new(),
        )
        .is_err());
    }

    #[test]
    fn plain_http_rejects_ambiguous_or_stacked_transfer_framing() {
        for headers in [
            "Transfer-Encoding: chunked\r\nContent-Length: 3",
            "Transfer-Encoding: gzip, chunked",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: chunked,",
        ] {
            let request = format!(
                "POST http://example.com/upload HTTP/1.1\r\nHost: example.com\r\n{headers}"
            );
            assert!(
                parse_http_request(request.as_bytes(), Vec::new()).is_err(),
                "must reject ambiguous framing: {headers}"
            );
        }
    }

    #[tokio::test]
    async fn plain_http_preserves_trailing_body_and_subsequent_stream_bytes() {
        let (mut client, mut server) = tcp_pair("127.0.0.1:0").await;
        client
            .write_all(
                b"POST http://api.example.com:8080/upload HTTP/1.1\r\nHost: api.example.com:8080\r\nProxy-Connection: keep-alive\r\nContent-Length: 10\r\n\r\npart1",
            )
            .await
            .unwrap();

        let (target, prepend, _reservation) =
            prepare_http_inbound(&mut server, test_reservation, test_deadline())
                .await
                .unwrap();
        assert_eq!(target, "api.example.com:8080");

        client.write_all(b"part2").await.unwrap();
        client.shutdown().await.unwrap();

        let mut stream = PrependReadStream::new(prepend, server);
        let mut forwarded = Vec::new();
        stream.read_to_end(&mut forwarded).await.unwrap();
        assert_eq!(
            forwarded,
            b"POST /upload HTTP/1.1\r\nHost: api.example.com:8080\r\nContent-Length: 10\r\n\r\npart1part2"
        );
    }

    #[tokio::test]
    async fn read_http_head_handles_split_terminator_and_enforces_16kib_limit() {
        let (mut client, mut server) = tcp_pair("127.0.0.1:0").await;
        let writer = tokio::spawn(async move {
            client
                .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            client.write_all(b"\n\r\nbody").await.unwrap();
        });
        let (head, trailing) = read_http_head(&mut server, test_deadline()).await.unwrap();
        writer.await.unwrap();
        assert_eq!(
            head,
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com"
        );
        assert_eq!(trailing, b"body");

        let (mut client, mut server) = tcp_pair("127.0.0.1:0").await;
        let oversized = vec![b'A'; MAX_HTTP_HEADER_BYTES + 128];
        let writer = tokio::spawn(async move {
            let _ = client.write_all(&oversized).await;
            let mut resp = vec![0u8; HTTP_BAD_REQUEST.len()];
            client.read_exact(&mut resp).await.unwrap();
            assert_eq!(resp, HTTP_BAD_REQUEST);
        });
        assert!(
            prepare_http_inbound(&mut server, test_reservation, test_deadline())
                .await
                .is_err()
        );
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn handle_returns_ok_when_local_connection_closes_before_request() {
        crate::init_crypto();
        let dir = std::env::temp_dir().join(format!(
            "otter-socks-test-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        crate::config::setup_server(&dir, "localhost", "127.0.0.1:0").unwrap();
        let client_path = dir.join("client.toml");
        crate::config::import_invitation(&dir.join("invitation.json"), &client_path).unwrap();
        let cfg = crate::config::load_client(&client_path).unwrap();
        let transport = Arc::new(ClientTransport::new(cfg.clone()).unwrap());
        let hub = Hub::default();

        let (mut client, server) = tcp_pair("127.0.0.1:0").await;
        client.shutdown().await.unwrap();
        drop(client);

        let res = timeout(
            Duration::from_secs(2),
            handle(server, transport.clone(), Arc::new(cfg), hub),
        )
        .await
        .expect("handle timed out on immediate pre-request close");
        transport.close();
        assert!(
            res.is_ok(),
            "unexpected error on immediate pre-request close: {res:?}"
        );
    }

    #[tokio::test]
    async fn socks_handshake_read_exact_phase_times_out_on_slow_drip() {
        crate::init_crypto();
        let dir = std::env::temp_dir().join(format!(
            "otter-socks-timeout-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        crate::config::setup_server(&dir, "localhost", "127.0.0.1:0").unwrap();
        let client_path = dir.join("client.toml");
        crate::config::import_invitation(&dir.join("invitation.json"), &client_path).unwrap();
        let cfg = crate::config::load_client(&client_path).unwrap();
        let transport = Arc::new(ClientTransport::new(cfg.clone()).unwrap());

        // Complete the greeting, then stall mid-request: the post-peek
        // read_exact phase must still be bounded by the handshake deadline.
        let (mut client, server) = tcp_pair("127.0.0.1:0").await;
        let task = tokio::spawn(handle_with_handshake_timeout(
            server,
            transport.clone(),
            Arc::new(cfg),
            Hub::default(),
            Duration::from_millis(300),
        ));
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        client.write_all(&[5, 1, 0, 1, 127]).await.unwrap();
        let err = timeout(Duration::from_secs(3), task)
            .await
            .expect("handshake task hung past its deadline")
            .unwrap()
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("SOCKS5 handshake timeout"),
            "{err:#}"
        );
        transport.close();
    }
}
