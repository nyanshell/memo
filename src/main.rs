//! CLI entrypoint for the Sphinx Notes Rust server.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs as _};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;
use url::Url;

use sphinx_notes::app::create_api_router_with_shutdown;
use sphinx_notes::config::Settings;
use sphinx_notes::docs_server::create_docs_router;
use sphinx_notes::git_ops;

const DEFAULT_HEALTHCHECK_URL: &str = "http://127.0.0.1:8001/health";
const DEFAULT_CONTAINER_HTML_DIR: &str = "/workspace/html/current";

fn print_usage() {
    println!(
        "sphinx-notes {}\n\n\
         USAGE:\n  \
           sphinx-notes [COMMAND]\n\n\
         COMMANDS:\n  \
           serve             Run API/MCP server (and docs server if DOCS_HTML_DIR is set)\n  \
           serve-api         Run only the API/MCP/OAuth server (API_LISTEN_ADDR)\n  \
           serve-docs        Run only the static Sphinx HTML server (DOCS_LISTEN_ADDR)\n  \
           healthcheck [URL] Probe an HTTP endpoint and exit 0 on 2xx\n  \
           --help, -h        Show this message\n  \
           --version, -V     Show version",
        env!("CARGO_PKG_VERSION")
    );
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,tower_http=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

fn run_healthcheck(raw_url: &str) -> ExitCode {
    let Ok(parsed) = Url::parse(raw_url) else {
        eprintln!("Invalid healthcheck URL: {raw_url}");
        return ExitCode::FAILURE;
    };
    let Some(host) = parsed.host_str() else {
        eprintln!("Healthcheck URL missing host: {raw_url}");
        return ExitCode::FAILURE;
    };
    let Some(port) = parsed.port_or_known_default() else {
        eprintln!("Healthcheck URL missing port: {raw_url}");
        return ExitCode::FAILURE;
    };
    let path = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_owned(),
    };

    let Ok(mut addrs) = (host, port).to_socket_addrs() else {
        eprintln!("Failed to resolve {host}:{port}");
        return ExitCode::FAILURE;
    };
    let Some(addr) = addrs.next() else {
        eprintln!("No addresses resolved for {host}:{port}");
        return ExitCode::FAILURE;
    };

    let timeout = Duration::from_secs(2);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return ExitCode::FAILURE;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return ExitCode::FAILURE;
    }

    let mut buf = [0u8; 256];
    let Ok(n) = stream.read(&mut buf) else {
        return ExitCode::FAILURE;
    };
    let status_line = std::str::from_utf8(&buf[..n])
        .ok()
        .and_then(|s| s.lines().next())
        .unwrap_or_default();
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);

    if (200..300).contains(&code) {
        ExitCode::SUCCESS
    } else {
        eprintln!("Healthcheck failed with status line: {status_line}");
        ExitCode::FAILURE
    }
}

async fn shutdown_signal(ct: CancellationToken) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    tracing::info!("shutdown signal received, draining connections");
    ct.cancel();
}

async fn serve_router(
    addr: SocketAddr,
    router: axum::Router,
    label: &'static str,
    ct: CancellationToken,
) -> Result<(), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|err| format!("Failed to bind {label} on {addr}: {err}"))?;
    tracing::info!(%addr, service = label, "listening");
    axum::serve(listener, router)
        .with_graceful_shutdown(ct.cancelled_owned())
        .await
        .map_err(|err| format!("{label} server error: {err}"))
}

async fn run_async(mode: &str) -> Result<(), String> {
    let settings = Settings::from_env();
    let ct = CancellationToken::new();
    let shutdown_ct = ct.clone();
    tokio::spawn(async move {
        shutdown_signal(shutdown_ct).await;
    });

    match mode {
        "serve-api" => {
            let api_addr = settings.api_listen_addr;
            let router = create_api_router_with_shutdown(settings, ct.clone())
                .map_err(|err| err.to_string())?;
            serve_router(api_addr, router, "api", ct).await
        }
        "serve-docs" => {
            let html_dir = settings
                .docs_html_dir
                .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTAINER_HTML_DIR));
            tracing::info!(dir = %html_dir.display(), "serving static Sphinx HTML");
            let router = create_docs_router(html_dir);
            serve_router(settings.docs_listen_addr, router, "docs", ct).await
        }
        "serve" => {
            let api_addr = settings.api_listen_addr;
            let docs_addr = settings.docs_listen_addr;
            let docs_html_dir = settings.docs_html_dir.clone();
            let api_router = create_api_router_with_shutdown(settings, ct.clone())
                .map_err(|err| err.to_string())?;

            if let Some(html_dir) = docs_html_dir {
                tracing::info!(dir = %html_dir.display(), "serving static Sphinx HTML");
                let docs_router = create_docs_router(html_dir);
                let api_fut = serve_router(api_addr, api_router, "api", ct.clone());
                let docs_fut = serve_router(docs_addr, docs_router, "docs", ct);
                tokio::try_join!(api_fut, docs_fut).map(|((), ())| ())
            } else {
                serve_router(api_addr, api_router, "api", ct).await
            }
        }
        other => Err(format!("Unknown command: {other}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map_or("serve", String::as_str);

    match command {
        "--help" | "-h" | "help" => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        "--version" | "-V" => {
            println!("sphinx-notes {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        "healthcheck" => {
            let target = args.get(1).map_or(DEFAULT_HEALTHCHECK_URL, String::as_str);
            return run_healthcheck(target);
        }
        "serve" | "serve-api" | "serve-docs" => {}
        other => {
            eprintln!("Unknown command: {other}");
            print_usage();
            return ExitCode::FAILURE;
        }
    }

    if command != "serve-docs" {
        git_ops::init_libgit2();
    }
    init_tracing();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Failed to initialize Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(run_async(command)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "server exited with error");
            ExitCode::FAILURE
        }
    }
}
