use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use chrono::{DateTime, FixedOffset, Utc};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::Incoming,
    client::conn::http1,
    header::{self, HeaderMap, HeaderName, HeaderValue},
    server::conn,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde::Deserialize;
use std::{
    convert::Infallible,
    env, fs,
    io::{BufReader, IsTerminal},
    process::ExitStatus,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    process::Command,
    signal::unix::{SignalKind, signal},
    sync::Semaphore,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use url::Url;

const API: &str = "https://gh.akkio.cc/api/available";
const GH_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "gist.github.com",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];
type BoxError = Box<dyn std::error::Error + Send + Sync>;
type Body = UnsyncBoxBody<Bytes, BoxError>;

#[derive(Deserialize)]
struct Lease {
    proxy_url: String,
    username: String,
    password: String,
    expires_at: u64,
}

struct Proxy {
    host: String,
    port: u16,
    auth: String,
    local_auth: String,
    tunnels: Arc<Semaphore>,
    tls: TlsConnector,
    connections: Arc<Semaphore>,
}

fn github(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    GH_HOSTS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(host))
}

fn simple(status: StatusCode, text: &'static str) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(
            Full::new(Bytes::from_static(text.as_bytes()))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .expect("constant response")
}

fn secure_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).context("invalid URL")?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "expected an HTTPS URL without userinfo or fragment"
    );
    Ok(url)
}

async fn lease(local_auth: String) -> Result<(Proxy, u64)> {
    let api = secure_url(&env::var("FAST_GH_API_URL").unwrap_or_else(|_| API.to_owned()))?;
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut http = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15));
    if let Some(path) = env::var_os("FAST_GH_CA_FILE") {
        let pem = fs::read(path).context("read FAST_GH_CA_FILE")?;
        for cert in rustls_pemfile::certs(&mut BufReader::new(&pem[..])) {
            roots.add(cert?)?;
        }
        for cert in reqwest::Certificate::from_pem_bundle(&pem)? {
            http = http.add_root_certificate(cert);
        }
    }
    let response = http
        .build()?
        .post(api)
        .header(header::CONTENT_TYPE, "application/json")
        .body("{}")
        .send()
        .await
        .context("request temporary GitHub proxy")?;
    if response.status() == StatusCode::TOO_MANY_REQUESTS {
        let delay = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("?");
        bail!("activation limit reached; retry in {delay}s");
    }
    let lease: Lease = response
        .error_for_status()?
        .json()
        .await
        .context("read proxy lease")?;
    let endpoint = secure_url(&lease.proxy_url)?;
    ensure!(
        endpoint.path() == "/" && endpoint.query().is_none(),
        "invalid proxy endpoint"
    );
    ensure!(
        !lease.username.is_empty() && !lease.username.contains(':') && !lease.password.is_empty(),
        "invalid proxy credentials"
    );
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let auth = STANDARD.encode(format!("{}:{}", lease.username, lease.password));
    Ok((
        Proxy {
            host: endpoint
                .host_str()
                .expect("validated host")
                .trim_matches(['[', ']'])
                .to_owned(),
            port: endpoint
                .port_or_known_default()
                .expect("HTTPS default port"),
            auth,
            local_auth,
            tunnels: Arc::new(Semaphore::new(128)),
            tls: TlsConnector::from(Arc::new(config)),
            connections: Arc::new(Semaphore::new(128)),
        },
        lease.expires_at,
    ))
}

async fn connect_remote(proxy: &Proxy, host: &str) -> Result<TlsStream<TcpStream>> {
    let socket = TcpStream::connect((proxy.host.as_str(), proxy.port)).await?;
    let name = ServerName::try_from(proxy.host.clone())?;
    let mut stream = proxy.tls.connect(name, socket).await?;
    let authority = format!("{host}:443");
    stream.write_all(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {}\r\n\r\n",
        proxy.auth
    ).as_bytes()).await?;
    stream.flush().await?;
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") && headers.len() < 8192 {
        headers.push(stream.read_u8().await?);
    }
    ensure!(headers.ends_with(b"\r\n\r\n"), "oversized proxy response");
    let status = headers
        .split(|byte| *byte == b'\n')
        .next()
        .and_then(|line| std::str::from_utf8(line).ok())
        .and_then(|line| line.split_ascii_whitespace().nth(1));
    if status == Some("407") {
        bail!("proxy credential expired or rejected; start a new session");
    }
    ensure!(
        status == Some("200"),
        "remote proxy refused connection ({})",
        status.unwrap_or("invalid response")
    );
    Ok(stream)
}

async fn tunnel(mut request: Request<Incoming>, proxy: Arc<Proxy>) -> Result<Response<Body>> {
    let authority = request
        .uri()
        .authority()
        .context("CONNECT must use host:port")?;
    ensure!(!authority.as_str().contains('@'), "userinfo is not allowed");
    let host = authority.host().trim_matches(['[', ']']).to_owned();
    let port = authority
        .port_u16()
        .context("CONNECT needs an explicit port")?;
    let Ok(slot) = proxy.tunnels.clone().try_acquire_owned() else {
        return Ok(simple(
            StatusCode::SERVICE_UNAVAILABLE,
            "local tunnel limit\n",
        ));
    };
    let on_upgrade = hyper::upgrade::on(&mut request);
    if github(&host) {
        ensure!(port == 443, "only HTTPS is proxied for GitHub");
        let remote = match timeout(
            Duration::from_secs(20),
            connect_remote(&proxy, host.to_ascii_lowercase().trim_end_matches('.')),
        )
        .await
        {
            Ok(Ok(remote)) => remote,
            Ok(Err(err)) => {
                eprintln!("fast-gh: {err}");
                return Ok(simple(
                    StatusCode::BAD_GATEWAY,
                    "GitHub proxy connection failed; see terminal output\n",
                ));
            }
            Err(_) => {
                return Ok(simple(
                    StatusCode::GATEWAY_TIMEOUT,
                    "GitHub proxy connection timed out\n",
                ));
            }
        };
        tokio::spawn(async move {
            let _slot = slot;
            if let Ok(client) = on_upgrade.await {
                let _ = copy_bidirectional(&mut TokioIo::new(client), &mut { remote }).await;
            }
        });
    } else {
        let direct = timeout(
            Duration::from_secs(20),
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        .context("direct connection timed out")?
        .context("direct connection failed")?;
        tokio::spawn(async move {
            let _slot = slot;
            if let Ok(client) = on_upgrade.await {
                let _ = copy_bidirectional(&mut TokioIo::new(client), &mut { direct }).await;
            }
        });
    }
    Ok(simple(StatusCode::OK, ""))
}

fn drop_hop_headers(headers: &mut HeaderMap) {
    let named: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|v| HeaderName::from_bytes(v.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

async fn http_direct(mut request: Request<Incoming>) -> Result<Response<Body>> {
    let uri = request.uri();
    if uri.scheme_str() != Some("http") || uri.authority().is_none() {
        return Ok(simple(
            StatusCode::BAD_REQUEST,
            "expected an absolute HTTP proxy URL\n",
        ));
    }
    let authority = uri.authority().expect("checked").clone();
    ensure!(!authority.as_str().contains('@'), "userinfo is not allowed");
    let host = authority.host().trim_matches(['[', ']']);
    if github(host) {
        let dest = format!(
            "https://{}{}",
            host.trim_end_matches('.'),
            uri.path_and_query().map(|v| v.as_str()).unwrap_or("/")
        );
        let mut response = simple(StatusCode::TEMPORARY_REDIRECT, "");
        response
            .headers_mut()
            .insert(header::LOCATION, HeaderValue::from_str(&dest)?);
        return Ok(response);
    }
    let socket = timeout(
        Duration::from_secs(20),
        TcpStream::connect((host, authority.port_u16().unwrap_or(80))),
    )
    .await
    .context("direct connection timed out")?
    .context("direct connection failed")?;
    let path: Uri = uri
        .path_and_query()
        .map(|part| part.as_str())
        .unwrap_or("/")
        .parse()?;
    *request.uri_mut() = path;
    drop_hop_headers(request.headers_mut());
    request
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_str(authority.as_str())?);
    let (mut tx, connection) = http1::handshake(TokioIo::new(socket)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut response = tx
        .send_request(request)
        .await?
        .map(|body| body.map_err(|err| Box::new(err) as BoxError).boxed_unsync());
    drop_hop_headers(response.headers_mut());
    Ok(response)
}

async fn handle(req: Request<Incoming>, proxy: Arc<Proxy>) -> Result<Response<Body>, Infallible> {
    let local_auth = req
        .headers()
        .get(header::PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if local_auth != Some(proxy.local_auth.as_str()) {
        let mut response = simple(
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            "local proxy credentials required\n",
        );
        response.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"fast-gh-local\""),
        );
        return Ok(response);
    }
    let result = if req.method() == Method::CONNECT {
        tunnel(req, proxy).await
    } else {
        http_direct(req).await
    };
    Ok(result.unwrap_or_else(|_| simple(StatusCode::BAD_GATEWAY, "local forwarding failed\n")))
}

async fn serve(listener: TcpListener, proxy: Arc<Proxy>) -> Result<()> {
    loop {
        let (socket, _) = listener.accept().await?;
        let Ok(slot) = proxy.connections.clone().try_acquire_owned() else {
            continue;
        };
        let proxy = proxy.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(move |req| handle(req, proxy.clone())),
                )
                .with_upgrades()
                .await;
        });
    }
}

fn child_status(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .or_else(|| status.signal().map(|sig| 128 + sig))
        .unwrap_or(1)
}

fn utf8_locale(lc_all: Option<&str>, lc_ctype: Option<&str>, lang: Option<&str>) -> bool {
    let effective = [lc_all, lc_ctype, lang]
        .into_iter()
        .flatten()
        .find(|value| !value.is_empty())
        .unwrap_or("C");
    let without_modifier = effective.split('@').next().unwrap_or(effective);
    let encoding = without_modifier
        .split_once('.')
        .map_or(without_modifier, |(_, encoding)| encoding);
    encoding.eq_ignore_ascii_case("utf-8") || encoding.eq_ignore_ascii_case("utf8")
}

fn chinese_output() -> bool {
    utf8_locale(
        env::var("LC_ALL").ok().as_deref(),
        env::var("LC_CTYPE").ok().as_deref(),
        env::var("LANG").ok().as_deref(),
    )
}

fn beijing_expiry(expires_at: u64) -> Option<String> {
    let instant = DateTime::<Utc>::from_timestamp(i64::try_from(expires_at).ok()?, 0)?;
    Some(
        instant
            .with_timezone(&FixedOffset::east_opt(8 * 3600)?)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string(),
    )
}

fn activation_notice(chinese: bool, expiry: Option<&str>) -> String {
    if chinese {
        let expiry = expiry.unwrap_or("未知");
        format!("[fast-gh] GitHub 加速环境已激活。凭据过期时间：{expiry}。输入 exit 退出。")
    } else {
        let expiry = expiry.unwrap_or("unknown");
        format!("fast-gh: GitHub proxy active. Credential expiry: {expiry}. Type exit to leave.")
    }
}

async fn run() -> Result<i32> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut random = [0; 24];
    getrandom::fill(&mut random)
        .map_err(|err| anyhow::anyhow!("OS randomness unavailable: {err}"))?;
    let password: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let local_proxy = format!("http://fast-gh:{password}@{}", listener.local_addr()?);
    let local_auth = format!("Basic {}", STANDARD.encode(format!("fast-gh:{password}")));
    let (proxy, expires_at) = lease(local_auth).await?;
    let server = serve(listener, Arc::new(proxy));
    tokio::pin!(server);

    let mut int = signal(SignalKind::interrupt())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut hup = signal(SignalKind::hangup())?;
    let mut cmd = Command::new("bash");
    cmd.args(["--noprofile", "--norc", "-i"])
        .env("PS1", "[fast-gh] \\w \\$ ")
        .env("HISTFILE", "/dev/null")
        .kill_on_drop(true);
    for key in ["http_proxy", "https_proxy", "HTTPS_PROXY"] {
        cmd.env(key, &local_proxy);
    }
    for key in [
        "HTTP_PROXY",
        "all_proxy",
        "ALL_PROXY",
        "no_proxy",
        "NO_PROXY",
    ] {
        cmd.env_remove(key);
    }
    eprintln!(
        "{}",
        activation_notice(chinese_output(), beijing_expiry(expires_at).as_deref())
    );
    let mut child = cmd.spawn().context("start session command")?;
    loop {
        tokio::select! {
            status = child.wait() => return Ok(child_status(status?)),
            result = &mut server => { result?; bail!("local proxy stopped"); }
            _ = term.recv() => { child.kill().await?; return Ok(143); }
            _ = hup.recv() => { child.kill().await?; return Ok(129); }
            _ = int.recv() => {} // The foreground shell/job handles terminal Ctrl+C.
        }
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let mut args = env::args_os().skip(1);
    match (args.next(), args.next()) {
        (Some(flag), None) if flag == "--version" => {
            println!("fast-gh {}", env!("CARGO_PKG_VERSION"));
            return std::process::ExitCode::SUCCESS;
        }
        (None, None) => {}
        _ => {
            eprintln!(
                "{}",
                if chinese_output() {
                    "fast-gh：启动时不接受命令参数，请先进入交互式会话。"
                } else {
                    "fast-gh: no command arguments accepted; enter the interactive shell first"
                }
            );
            return std::process::ExitCode::from(2);
        }
    }
    if !std::io::stdin().is_terminal() {
        eprintln!(
            "{}",
            if chinese_output() {
                "fast-gh：需要交互式终端。"
            } else {
                "fast-gh: an interactive terminal is required"
            }
        );
        return std::process::ExitCode::FAILURE;
    }
    match run().await {
        Ok(code) => std::process::ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("fast-gh: {err:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
