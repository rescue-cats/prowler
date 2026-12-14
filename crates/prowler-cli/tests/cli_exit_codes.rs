use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::process::Command as StdCommand;

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;

async fn spawn_local_http_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|_req: http::Request<hyper::body::Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"ok")))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    addr
}

#[tokio::test]
async fn config_exit_code_0_on_pass_and_1_on_assertion_failure() {
    let addr = spawn_local_http_server().await;
    let bin = env!("CARGO_BIN_EXE_prowler");

    let pass_path = std::env::temp_dir().join(format!("prowler_pass_{}.toml", addr.port()));
    let pass_toml = format!(
        r#"
[defaults]
timeout_ms = 2000
include_public_dns = false

[[targets]]
name = "Local OK"
url = "http://127.0.0.1:{}/health"

[targets.assert]
expected_status = 200
max_ttfb_ms = 2000
"#,
        addr.port()
    );
    fs::write(&pass_path, pass_toml).unwrap();

    let out_pass = TokioCommand::new(bin)
        .args(["check", "--config", pass_path.to_str().unwrap(), "--json"])
        .output()
        .await
        .expect("run prowler pass");
    assert_eq!(
        out_pass.status.code(),
        Some(0),
        "stdout: {}, stderr: {}",
        String::from_utf8_lossy(&out_pass.stdout),
        String::from_utf8_lossy(&out_pass.stderr)
    );
    let _ = fs::remove_file(&pass_path);

    let fail_path = std::env::temp_dir().join(format!("prowler_fail_{}.toml", addr.port()));
    let fail_toml = format!(
        r#"
[defaults]
timeout_ms = 2000
include_public_dns = false

[[targets]]
name = "Local Fail"
url = "http://127.0.0.1:{}/health"

[targets.assert]
expected_status = 201
"#,
        addr.port()
    );
    fs::write(&fail_path, fail_toml).unwrap();

    let out_fail = TokioCommand::new(bin)
        .args(["check", "--config", fail_path.to_str().unwrap()])
        .output()
        .await
        .expect("run prowler fail");
    assert_eq!(out_fail.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out_fail.stdout);
    assert!(stdout.contains("[FAIL]"));
    assert!(stdout.contains("expected_status"));
    let _ = fs::remove_file(&fail_path);
}

#[test]
fn exit_code_2_on_invalid_cli_args_and_malformed_config() {
    let bin = env!("CARGO_BIN_EXE_prowler");

    let bad_cli = StdCommand::new(bin)
        .args(["check", "--unknown-flag"])
        .output()
        .expect("run prowler bad flag");
    assert_eq!(bad_cli.status.code(), Some(2));

    let bad_path = std::env::temp_dir().join("prowler_malformed_test.toml");
    fs::write(&bad_path, "this is = [not valid toml").unwrap();
    let bad_cfg = StdCommand::new(bin)
        .args(["check", "--config", bad_path.to_str().unwrap()])
        .output()
        .expect("run prowler bad config");
    assert_eq!(bad_cfg.status.code(), Some(2));
    let _ = fs::remove_file(&bad_path);
}
