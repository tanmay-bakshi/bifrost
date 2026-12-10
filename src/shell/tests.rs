use std::sync::Arc;
use std::time::Duration;

use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, ssh_key};
use russh::{Channel, ChannelMsg, ChannelOpenFailure};
use russh::{Disconnect, client};
use tempfile::tempdir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tokio_tungstenite::accept_async;

use crate::network::NetworkTarget;
use crate::platform::{ShellFamily, ShellLaunch};
use crate::socks::{
    SOCKS_ATYP_DOMAIN_NAME, SOCKS_ATYP_IPV4, SOCKS_AUTH_NONE, SOCKS_CMD_CONNECT,
    SOCKS_REPLY_COMMAND_NOT_SUPPORTED, SOCKS_REPLY_SUCCESS, SOCKS_VERSION,
    negotiate_socks5_connect,
};
use crate::websocket_to_io;

use super::client::connect_authenticated_client_transport;
use super::common::{NoopClientHandler, SSH_EXTENDED_DATA_STDERR};
use super::local_proxy::start_ssh_proxy_listener;
use super::remote::run_remote_shell_server;
use super::socks::start_dynamic_forward_listener;

async fn none_authentication_succeeds<S>(io: S, username: &str) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let client_config = Arc::new(client::Config {
        inactivity_timeout: None,
        ..client::Config::default()
    });
    let mut session = client::connect_stream(client_config, io, NoopClientHandler)
        .await
        .unwrap();
    let auth_result = session
        .authenticate_none(username.to_string())
        .await
        .unwrap();
    let success = auth_result.success();
    let _ = session
        .disconnect(
            russh::Disconnect::ByApplication,
            "none authentication check complete",
            "en-US",
        )
        .await;
    success
}

async fn connect_none_authenticated_client<S>(
    io: S,
    username: &str,
) -> client::Handle<NoopClientHandler>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let client_config = Arc::new(client::Config {
        inactivity_timeout: None,
        ..client::Config::default()
    });
    let mut session = client::connect_stream(client_config, io, NoopClientHandler)
        .await
        .unwrap();
    let auth_result = session
        .authenticate_none(username.to_string())
        .await
        .unwrap();
    assert!(auth_result.success());
    session
}

async fn collect_interactive_shell_output(
    channel: &mut Channel<client::Msg>,
    shell: &ShellLaunch,
    marker: &str,
) -> String {
    channel
        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
        .await
        .unwrap();
    channel.request_shell(true).await.unwrap();
    let command = match shell.family() {
        ShellFamily::Posix => format!("printf '{marker}\\n'; exit\n"),
        ShellFamily::PowerShell => format!("Write-Output '{marker}'\r\nexit\r\n"),
    };
    channel.data(command.as_bytes()).await.unwrap();

    let mut response = Vec::new();
    let mut terminal_pending = Vec::new();
    loop {
        let maybe_message = channel.wait().await;
        let Some(message) = maybe_message else {
            break;
        };
        match message {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                let rendered =
                    emulate_terminal_responses(channel, &mut terminal_pending, data.as_ref()).await;
                response.extend_from_slice(&rendered);
            }
            ChannelMsg::ExitStatus { .. } => break,
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    response.extend_from_slice(&terminal_pending);
    String::from_utf8_lossy(&response).into_owned()
}

fn marker_exec_command(shell: &ShellLaunch, marker: &str) -> String {
    match shell.family() {
        ShellFamily::Posix => format!("printf '{marker}\\n'"),
        ShellFamily::PowerShell => format!("Write-Output '{marker}'"),
    }
}

fn large_output_exec_command(shell: &ShellLaunch, byte_count: usize) -> String {
    match shell.family() {
        ShellFamily::Posix => format!("head -c {byte_count} /dev/zero | tr '\\0' 'x'"),
        ShellFamily::PowerShell => {
            format!("[Console]::Out.Write(('x' * {byte_count}))")
        }
    }
}

async fn collect_exec_output(
    channel: &mut Channel<client::Msg>,
    command: &str,
) -> (String, String, u32) {
    channel.exec(true, command).await.unwrap();
    collect_channel_output(channel).await
}

async fn collect_channel_output(channel: &mut Channel<client::Msg>) -> (String, String, u32) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_status = None;
    let mut saw_eof = false;
    loop {
        let maybe_message = channel.wait().await;
        let Some(message) = maybe_message else {
            break;
        };
        match message {
            ChannelMsg::Data { data } => stdout.extend_from_slice(data.as_ref()),
            ChannelMsg::ExtendedData {
                data,
                ext: SSH_EXTENDED_DATA_STDERR,
            } => {
                stderr.extend_from_slice(data.as_ref());
            }
            ChannelMsg::Eof => {
                saw_eof = true;
                if exit_status.is_some() {
                    break;
                }
            }
            ChannelMsg::ExitStatus {
                exit_status: status,
            } => {
                exit_status = Some(status);
                if saw_eof {
                    break;
                }
            }
            ChannelMsg::Close => break,
            _ => {}
        }
    }

    (
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
        exit_status.unwrap(),
    )
}

async fn close_completed_session_channel(channel: &mut Channel<client::Msg>) {
    channel.close().await.unwrap();
    loop {
        let maybe_message = channel.wait().await;
        let Some(message) = maybe_message else {
            break;
        };
        if matches!(message, ChannelMsg::Close) {
            break;
        }
    }
}

async fn emulate_terminal_responses(
    channel: &mut Channel<client::Msg>,
    pending: &mut Vec<u8>,
    bytes: &[u8],
) -> Vec<u8> {
    const DEVICE_STATUS_REPORT: &[u8] = b"\x1b[6n";
    const CURSOR_POSITION_RESPONSE: &[u8] = b"\x1b[1;1R";

    pending.extend_from_slice(bytes);
    let mut rendered = Vec::new();

    while let Some(index) = find_subslice(pending, DEVICE_STATUS_REPORT) {
        rendered.extend_from_slice(&pending[..index]);
        channel.data(CURSOR_POSITION_RESPONSE).await.unwrap();
        pending.drain(..index + DEVICE_STATUS_REPORT.len());
    }

    let retained_suffix_length = longest_prefix_suffix_match(pending, DEVICE_STATUS_REPORT);
    let rendered_length = pending.len().saturating_sub(retained_suffix_length);
    rendered.extend_from_slice(&pending[..rendered_length]);
    pending.drain(..rendered_length);

    rendered
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn longest_prefix_suffix_match(buffer: &[u8], needle: &[u8]) -> usize {
    for prefix_length in (1..needle.len()).rev() {
        if buffer.ends_with(&needle[..prefix_length]) {
            return prefix_length;
        }
    }
    0
}

#[tokio::test]
async fn negotiates_socks5_domain_connect_request() {
    let (mut client_side, mut server_side) = duplex(1024);
    let server_task = tokio::spawn(async move { negotiate_socks5_connect(&mut server_side).await });

    client_side
        .write_all(&[SOCKS_VERSION, 1, SOCKS_AUTH_NONE])
        .await
        .unwrap();
    let mut method_response = [0_u8; 2];
    client_side.read_exact(&mut method_response).await.unwrap();
    assert_eq!(method_response, [SOCKS_VERSION, SOCKS_AUTH_NONE]);

    client_side
        .write_all(&[
            SOCKS_VERSION,
            SOCKS_CMD_CONNECT,
            0,
            SOCKS_ATYP_DOMAIN_NAME,
            11,
            b'e',
            b'x',
            b'a',
            b'm',
            b'p',
            b'l',
            b'e',
            b'.',
            b'c',
            b'o',
            b'm',
            0x04,
            0x38,
        ])
        .await
        .unwrap();

    let target = server_task.await.unwrap().unwrap();
    assert_eq!(target, NetworkTarget::new("example.com", 1080).unwrap());
}

#[tokio::test]
async fn rejects_unsupported_socks5_command() {
    let (mut client_side, mut server_side) = duplex(1024);
    let server_task = tokio::spawn(async move { negotiate_socks5_connect(&mut server_side).await });

    client_side
        .write_all(&[SOCKS_VERSION, 1, SOCKS_AUTH_NONE])
        .await
        .unwrap();
    let mut method_response = [0_u8; 2];
    client_side.read_exact(&mut method_response).await.unwrap();
    assert_eq!(method_response, [SOCKS_VERSION, SOCKS_AUTH_NONE]);

    client_side
        .write_all(&[
            SOCKS_VERSION,
            0x02,
            0,
            SOCKS_ATYP_IPV4,
            127,
            0,
            0,
            1,
            0x1f,
            0x90,
        ])
        .await
        .unwrap();

    let mut failure_response = [0_u8; 10];
    client_side.read_exact(&mut failure_response).await.unwrap();
    assert_eq!(
        failure_response,
        [
            SOCKS_VERSION,
            SOCKS_REPLY_COMMAND_NOT_SUPPORTED,
            0,
            SOCKS_ATYP_IPV4,
            0,
            0,
            0,
            0,
            0,
            0,
        ]
    );

    let error = server_task.await.unwrap().unwrap_err();
    assert!(error.to_string().contains("unsupported SOCKS command"));
}

#[tokio::test]
async fn forwards_direct_tcpip_channels_to_client_network() {
    let temp_dir = tempdir().unwrap();
    let allowed_private_key =
        PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
    let allowed_public_key = allowed_private_key.public_key().clone();
    let (client_io, server_io) = duplex(64 * 1024);
    let shell = ShellLaunch::detect_for_current_platform().unwrap();

    let server_task = tokio::spawn(run_remote_shell_server(
        server_io,
        "support-user".to_string(),
        allowed_public_key,
        temp_dir.path().to_path_buf(),
        shell,
    ));

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut socket, _) = echo_listener.accept().await.unwrap();
        let mut request = Vec::new();
        socket.read_to_end(&mut request).await.unwrap();
        socket.write_all(&request).await.unwrap();
        socket.shutdown().await.unwrap();
    });

    let client_config = Arc::new(client::Config {
        inactivity_timeout: None,
        ..client::Config::default()
    });
    let mut session = client::connect_stream(client_config, client_io, NoopClientHandler)
        .await
        .unwrap();
    let negotiated_hash = session.best_supported_rsa_hash().await.unwrap().flatten();
    let auth_result = session
        .authenticate_publickey(
            "support-user".to_string(),
            PrivateKeyWithHashAlg::new(Arc::new(allowed_private_key), negotiated_hash),
        )
        .await
        .unwrap();
    assert!(auth_result.success());

    let mut channel = session
        .channel_open_direct_tcpip("127.0.0.1", u32::from(echo_addr.port()), "127.0.0.1", 43123)
        .await
        .unwrap();
    channel.data(&b"ping through tunnel"[..]).await.unwrap();
    channel.eof().await.unwrap();

    let mut response = Vec::new();
    loop {
        let maybe_message = channel.wait().await;
        let Some(message) = maybe_message else {
            break;
        };
        match message {
            ChannelMsg::Data { data } => response.extend_from_slice(data.as_ref()),
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }

    assert_eq!(response, b"ping through tunnel");

    session
        .disconnect(Disconnect::ByApplication, "test complete", "en-US")
        .await
        .unwrap();
    echo_task.await.unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn runs_authenticated_transport_over_websocket_io() {
    let temp_dir = tempdir().unwrap();
    let allowed_private_key =
        Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let allowed_public_key = allowed_private_key.public_key().clone();
    let shell = ShellLaunch::detect_for_current_platform().unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let websocket = accept_async(socket).await.unwrap();
        run_remote_shell_server(
            websocket_to_io(websocket),
            "support-user".to_string(),
            allowed_public_key,
            temp_dir.path().to_path_buf(),
            shell,
        )
        .await
    });

    let (websocket, _) = tokio_tungstenite::connect_async(format!("ws://{listener_addr}"))
        .await
        .unwrap();
    let session = tokio::time::timeout(
        Duration::from_secs(5),
        connect_authenticated_client_transport(
            websocket_to_io(websocket),
            "support-user",
            Arc::clone(&allowed_private_key),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let shell = ShellLaunch::detect_for_current_platform().unwrap();
    let mut channel = session.channel_open_session().await.unwrap();
    let command = marker_exec_command(&shell, "websocket-exec");
    let (stdout, stderr, exit_status) = collect_exec_output(&mut channel, &command).await;

    assert_eq!(stderr, "");
    assert_eq!(exit_status, 0);
    assert!(stdout.contains("websocket-exec"));

    session
        .disconnect(russh::Disconnect::ByApplication, "test complete", "en-US")
        .await
        .unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn dynamic_forward_listener_routes_socks_connections_through_client_network() {
    let temp_dir = tempdir().unwrap();
    let allowed_private_key =
        Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let allowed_public_key = allowed_private_key.public_key().clone();
    let (client_io, server_io) = duplex(64 * 1024);
    let shell = ShellLaunch::detect_for_current_platform().unwrap();

    let server_task = tokio::spawn(run_remote_shell_server(
        server_io,
        "support-user".to_string(),
        allowed_public_key,
        temp_dir.path().to_path_buf(),
        shell,
    ));

    let upstream_session = Arc::new(RwLock::new(
        connect_authenticated_client_transport(
            client_io,
            "support-user",
            Arc::clone(&allowed_private_key),
        )
        .await
        .unwrap(),
    ));
    let dynamic_forward_listener = start_dynamic_forward_listener(
        Arc::clone(&upstream_session),
        Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap()),
    )
    .await
    .unwrap();

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut socket, _) = echo_listener.accept().await.unwrap();
        let mut request = Vec::new();
        socket.read_to_end(&mut request).await.unwrap();
        socket.write_all(&request).await.unwrap();
        socket.shutdown().await.unwrap();
    });

    let mut socks_stream = TcpStream::connect(dynamic_forward_listener.local_addr())
        .await
        .unwrap();
    socks_stream
        .write_all(&[SOCKS_VERSION, 1, SOCKS_AUTH_NONE])
        .await
        .unwrap();
    let mut method_response = [0_u8; 2];
    socks_stream.read_exact(&mut method_response).await.unwrap();
    assert_eq!(method_response, [SOCKS_VERSION, SOCKS_AUTH_NONE]);

    let port_bytes = echo_addr.port().to_be_bytes();
    socks_stream
        .write_all(&[
            SOCKS_VERSION,
            SOCKS_CMD_CONNECT,
            0,
            SOCKS_ATYP_DOMAIN_NAME,
            9,
            b'l',
            b'o',
            b'c',
            b'a',
            b'l',
            b'h',
            b'o',
            b's',
            b't',
            port_bytes[0],
            port_bytes[1],
        ])
        .await
        .unwrap();

    let mut connect_response = [0_u8; 10];
    socks_stream
        .read_exact(&mut connect_response)
        .await
        .unwrap();
    assert_eq!(connect_response[0], SOCKS_VERSION);
    assert_eq!(connect_response[1], SOCKS_REPLY_SUCCESS);

    socks_stream
        .write_all(b"hello through socks")
        .await
        .unwrap();
    socks_stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    socks_stream.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"hello through socks");

    drop(dynamic_forward_listener);
    {
        let session_guard = upstream_session.read().await;
        session_guard
            .disconnect(russh::Disconnect::ByApplication, "test complete", "en-US")
            .await
            .unwrap();
    }
    echo_task.await.unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn executes_noninteractive_commands_over_authenticated_transport() {
    let temp_dir = tempdir().unwrap();
    let allowed_private_key =
        Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let allowed_public_key = allowed_private_key.public_key().clone();
    let (client_io, server_io) = duplex(64 * 1024);
    let shell = ShellLaunch::detect_for_current_platform().unwrap();

    let server_task = tokio::spawn(run_remote_shell_server(
        server_io,
        "support-user".to_string(),
        allowed_public_key,
        temp_dir.path().to_path_buf(),
        shell.clone(),
    ));

    let session =
        connect_authenticated_client_transport(client_io, "support-user", allowed_private_key)
            .await
            .unwrap();
    let mut channel = session.channel_open_session().await.unwrap();
    let command = marker_exec_command(&shell, "direct-exec");
    let (stdout, stderr, exit_status) = collect_exec_output(&mut channel, &command).await;

    assert_eq!(stderr, "");
    assert_eq!(exit_status, 0);
    assert!(stdout.contains("direct-exec"));

    session
        .disconnect(russh::Disconnect::ByApplication, "test complete", "en-US")
        .await
        .unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn rejected_session_requests_preserve_the_channel_state() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let temp_dir = tempdir().unwrap();
        let key =
            Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
        let (client_io, server_io) = duplex(64 * 1024);
        let shell = ShellLaunch::detect_for_current_platform().unwrap();
        let server_task = tokio::spawn(run_remote_shell_server(
            server_io,
            "support-user".to_string(),
            key.public_key().clone(),
            temp_dir.path().to_path_buf(),
            shell.clone(),
        ));
        let session = connect_authenticated_client_transport(client_io, "support-user", key)
            .await
            .unwrap();

        for with_pty in [false, true] {
            for request in ["pty", "shell", "exec"] {
                let mut channel = session.channel_open_session().await.unwrap();
                if with_pty {
                    channel
                        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
                        .await
                        .unwrap();
                    assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
                }
                let command = match shell.family() {
                    ShellFamily::Posix => "IFS= read -r value; printf 'accepted:%s\\n' \"$value\"",
                    ShellFamily::PowerShell => {
                        "$value = [Console]::ReadLine(); [Console]::WriteLine('accepted:' + $value)"
                    }
                };
                channel.exec(true, command).await.unwrap();
                assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
                match request {
                    "pty" => channel
                        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
                        .await
                        .unwrap(),
                    "shell" => channel.request_shell(true).await.unwrap(),
                    "exec" => channel.exec(true, "exit 99").await.unwrap(),
                    _ => unreachable!(),
                }
                assert!(matches!(channel.wait().await, Some(ChannelMsg::Failure)));
                channel.data(&b"still-connected\n"[..]).await.unwrap();
                let (stdout, stderr, status) = collect_channel_output(&mut channel).await;
                assert_eq!(status, 0, "pty={with_pty}, request={request}: {stderr}");
                assert!(
                    stdout.contains("accepted:still-connected"),
                    "pty={with_pty}, request={request}: {stdout:?}"
                );
                close_completed_session_channel(&mut channel).await;
            }
        }

        for with_pty in [false, true] {
            let mut channel = session.channel_open_session().await.unwrap();
            channel
                .set_env(true, "BIFROST_TEST_MARKER", "pending-channel-preserved")
                .await
                .unwrap();
            assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
            if with_pty {
                channel
                    .request_pty(true, "xterm", 80, 24, 0, 0, &[])
                    .await
                    .unwrap();
                assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
                channel
                    .request_pty(true, "xterm", 80, 24, 0, 0, &[])
                    .await
                    .unwrap();
            } else {
                channel.request_shell(true).await.unwrap();
            }
            assert!(matches!(channel.wait().await, Some(ChannelMsg::Failure)));
            let command = match shell.family() {
                ShellFamily::Posix => "printf '%s\\n' \"$BIFROST_TEST_MARKER\"",
                ShellFamily::PowerShell => "Write-Output $env:BIFROST_TEST_MARKER",
            };
            let (stdout, stderr, status) = collect_exec_output(&mut channel, command).await;
            assert_eq!(status, 0, "{stderr}");
            assert!(stdout.contains("pending-channel-preserved"));
            close_completed_session_channel(&mut channel).await;
        }
        session
            .disconnect(Disconnect::ByApplication, "test complete", "en-US")
            .await
            .unwrap();
        server_task.await.unwrap().unwrap();
    })
    .await
    .expect("rejected SSH request damaged its existing channel");
}

#[tokio::test]
#[cfg(unix)]
async fn pty_dimensions_preserve_unspecified_values_and_reject_overflow() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let temp_dir = tempdir().unwrap();
        let key =
            Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
        let (client_io, server_io) = duplex(64 * 1024);
        let shell = ShellLaunch::detect_for_current_platform().unwrap();
        let server_task = tokio::spawn(run_remote_shell_server(
            server_io,
            "support-user".to_string(),
            key.public_key().clone(),
            temp_dir.path().to_path_buf(),
            shell,
        ));
        let session = connect_authenticated_client_transport(client_io, "support-user", key)
            .await
            .unwrap();

        for stage in ["initial", "allocated", "running"] {
            let mut channel = session.channel_open_session().await.unwrap();
            channel
                .request_pty(true, "xterm", 65_536, 37, 0, 0, &[])
                .await
                .unwrap();
            assert!(matches!(channel.wait().await, Some(ChannelMsg::Failure)));
            let (cols, rows) = if stage == "initial" {
                (0, 0)
            } else {
                (101, 37)
            };
            channel
                .request_pty(true, "xterm", cols, rows, 0, 0, &[])
                .await
                .unwrap();
            assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
            if stage == "allocated" {
                channel.window_change(0, 45, 0, 0).await.unwrap();
            }
            channel.exec(true, "read value; stty size").await.unwrap();
            assert!(matches!(channel.wait().await, Some(ChannelMsg::Success)));
            if stage == "running" {
                channel.window_change(121, 0, 0, 0).await.unwrap();
            }
            channel.window_change(0, 0, 0, 0).await.unwrap();
            channel.window_change(u32::MAX, 1, 0, 0).await.unwrap();
            channel.data(&b"report-size\n"[..]).await.unwrap();
            let (stdout, stderr, status) = collect_channel_output(&mut channel).await;
            assert_eq!(status, 0, "{stage}: {stderr}");
            let expected = match stage {
                "initial" => "24 80",
                "allocated" => "45 101",
                "running" => "37 121",
                _ => unreachable!(),
            };
            assert!(
                stdout.lines().any(|line| line.trim() == expected),
                "{stage}: {stdout:?}"
            );
            close_completed_session_channel(&mut channel).await;
        }
        session
            .disconnect(Disconnect::ByApplication, "test complete", "en-US")
            .await
            .unwrap();
        server_task.await.unwrap().unwrap();
    })
    .await
    .expect("PTY dimension negotiation did not complete");
}

#[tokio::test]
async fn transfers_large_exec_output_through_bounded_channels() {
    let temp_dir = tempdir().unwrap();
    let allowed_private_key =
        Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let allowed_public_key = allowed_private_key.public_key().clone();
    let (client_io, server_io) = duplex(64 * 1024);
    let shell = ShellLaunch::detect_for_current_platform().unwrap();

    let server_task = tokio::spawn(run_remote_shell_server(
        server_io,
        "support-user".to_string(),
        allowed_public_key,
        temp_dir.path().to_path_buf(),
        shell.clone(),
    ));

    let session =
        connect_authenticated_client_transport(client_io, "support-user", allowed_private_key)
            .await
            .unwrap();
    let mut channel = session.channel_open_session().await.unwrap();
    let command = large_output_exec_command(&shell, 200_000);
    let (stdout, stderr, exit_status) = collect_exec_output(&mut channel, &command).await;

    assert_eq!(stderr, "");
    assert_eq!(exit_status, 0);
    assert_eq!(stdout.len(), 200_000);
    assert!(stdout.chars().all(|character| character == 'x'));

    session
        .disconnect(russh::Disconnect::ByApplication, "test complete", "en-US")
        .await
        .unwrap();
    server_task.await.unwrap().unwrap();
}

async fn assert_command_output_drained(with_pty: bool) {
    tokio::time::timeout(Duration::from_secs(30), async {
        let temp_dir = tempdir().unwrap();
        let private_key = Arc::new(
            PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap(),
        );
        let (client_io, server_io) = duplex(4096);
        let shell = ShellLaunch::detect_for_current_platform().unwrap();
        let server_task = tokio::spawn(run_remote_shell_server(
            server_io,
            "support-user".to_string(),
            private_key.public_key().clone(),
            temp_dir.path().to_path_buf(),
            shell.clone(),
        ));
        let config = Arc::new(client::Config {
            window_size: 4096,
            maximum_packet_size: 4096,
            inactivity_timeout: None,
            ..client::Config::default()
        });
        let mut session = client::connect_stream(config, client_io, NoopClientHandler).await.unwrap();
        assert!(session.authenticate_publickey(
            "support-user",
            PrivateKeyWithHashAlg::new(private_key, None),
        ).await.unwrap().success());
        let mut channel = session.channel_open_session().await.unwrap();
        if with_pty {
            channel.request_pty(true, "xterm", 80, 24, 0, 0, &[]).await.unwrap();
        }
        let size = 1024 * 1024;
        let command = match shell.family() {
            ShellFamily::Posix => format!(
                "head -c {size} /dev/zero | tr '\\0' 'x'; head -c {size} /dev/zero | tr '\\0' 'y' >&2; exit 23"
            ),
            ShellFamily::PowerShell => format!(
                "[Console]::Out.Write(('x' * {size})); [Console]::Error.Write(('y' * {size})); exit 23"
            ),
        };
        let (stdout, stderr, status) = collect_exec_output(&mut channel, &command).await;

        assert_eq!(status, 23);
        if with_pty {
            assert_eq!(stdout.len(), 2 * size);
            assert_eq!(stdout, format!("{}{}", "x".repeat(size), "y".repeat(size)));
            assert!(stderr.is_empty());
        } else {
            assert_eq!(stdout.len(), size);
            assert_eq!(stderr.len(), size);
            assert!(stdout.bytes().all(|byte| byte == b'x'));
            assert!(stderr.bytes().all(|byte| byte == b'y'));
        }
        session.disconnect(Disconnect::ByApplication, "test complete", "en-US").await.unwrap();
        server_task.await.unwrap().unwrap();
    }).await.expect("SSH command did not drain its output and close");
}

#[tokio::test]
async fn exec_output_is_drained_before_channel_eof() {
    assert_command_output_drained(false).await;
}

#[cfg(unix)]
#[tokio::test]
async fn pty_output_is_drained_before_channel_eof() {
    assert_command_output_drained(true).await;
}

#[tokio::test]
async fn concurrent_fast_commands_preserve_stdout_and_stderr() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let temp_dir = tempdir().unwrap();
        let key =
            Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
        let shell = ShellLaunch::detect_for_current_platform().unwrap();
        let (client_io, server_io) = duplex(4096);
        let server_task = tokio::spawn(run_remote_shell_server(
            server_io,
            "support-user".to_string(),
            key.public_key().clone(),
            temp_dir.path().to_path_buf(),
            shell.clone(),
        ));
        let session = connect_authenticated_client_transport(client_io, "support-user", key)
            .await
            .unwrap();
        let mut commands = tokio::task::JoinSet::new();
        for index in 0..16 {
            let mut channel = session.channel_open_session().await.unwrap();
            let command = match shell.family() {
                ShellFamily::Posix => format!("printf 'out-{index}'; printf 'err-{index}' >&2"),
                ShellFamily::PowerShell => format!(
                    "[Console]::Out.Write('out-{index}'); [Console]::Error.Write('err-{index}')"
                ),
            };
            commands.spawn(async move {
                let (stdout, stderr, status) = collect_exec_output(&mut channel, &command).await;
                assert_eq!(stdout, format!("out-{index}"));
                assert_eq!(stderr, format!("err-{index}"));
                assert_eq!(status, 0);
            });
        }
        while let Some(completed) = commands.join_next().await {
            completed.unwrap();
        }
        session
            .disconnect(Disconnect::ByApplication, "test complete", "en-US")
            .await
            .unwrap();
        server_task.await.unwrap().unwrap();
    })
    .await
    .expect("concurrent SSH commands did not drain and close");
}

#[cfg(unix)]
#[tokio::test]
async fn closing_a_busy_output_channel_reaps_its_process_and_keeps_ssh_usable() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let temp_dir = tempdir().unwrap();
        let key =
            Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
        let shell = ShellLaunch::detect_for_current_platform().unwrap();
        let (client_io, server_io) = duplex(4096);
        let server_task = tokio::spawn(run_remote_shell_server(
            server_io,
            "support-user".to_string(),
            key.public_key().clone(),
            temp_dir.path().to_path_buf(),
            shell.clone(),
        ));
        let session = connect_authenticated_client_transport(client_io, "support-user", key)
            .await
            .unwrap();
        for with_pty in [false, true] {
            let mut channel = session.channel_open_session().await.unwrap();
            if with_pty {
                channel
                    .request_pty(true, "xterm", 80, 24, 0, 0, &[])
                    .await
                    .unwrap();
            }
            channel
                .exec(true, "printf '%s\\n' $$; while :; do printf x; done")
                .await
                .unwrap();
            let mut output = Vec::new();
            let pid = loop {
                let message = channel
                    .wait()
                    .await
                    .expect("busy command ended before reporting its PID");
                if let ChannelMsg::Data { data } = message {
                    output.extend_from_slice(&data);
                    if let Some(end) = output.iter().position(|byte| *byte == b'\n') {
                        break std::str::from_utf8(&output[..end])
                            .unwrap()
                            .trim()
                            .parse::<u32>()
                            .unwrap();
                    }
                }
            };
            channel.close().await.unwrap();
            while let Some(message) = channel.wait().await {
                if matches!(message, ChannelMsg::Close) {
                    break;
                }
            }
            loop {
                let status = tokio::process::Command::new("sh")
                    .args([
                        "-c",
                        "kill -0 \"$1\" 2>/dev/null",
                        "process-probe",
                        &pid.to_string(),
                    ])
                    .status()
                    .await
                    .unwrap();
                if !status.success() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        let mut channel = session.channel_open_session().await.unwrap();
        let command = marker_exec_command(&shell, "after-cancellation");
        let (stdout, stderr, status) = collect_exec_output(&mut channel, &command).await;
        assert!(stdout.contains("after-cancellation"));
        assert!(stderr.is_empty());
        assert_eq!(status, 0);
        session
            .disconnect(Disconnect::ByApplication, "test complete", "en-US")
            .await
            .unwrap();
        server_task.await.unwrap().unwrap();
    })
    .await
    .expect("busy SSH channel cleanup did not complete");
}

#[tokio::test]
async fn reuses_authenticated_transport_for_multiple_shell_sessions() {
    let temp_dir = tempdir().unwrap();
    let allowed_private_key =
        Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let allowed_public_key = allowed_private_key.public_key().clone();
    let (client_io, server_io) = duplex(64 * 1024);
    let shell = ShellLaunch::detect_for_current_platform().unwrap();

    let server_task = tokio::spawn(run_remote_shell_server(
        server_io,
        "support-user".to_string(),
        allowed_public_key,
        temp_dir.path().to_path_buf(),
        shell.clone(),
    ));

    let session =
        connect_authenticated_client_transport(client_io, "support-user", allowed_private_key)
            .await
            .unwrap();

    let mut first_channel = session.channel_open_session().await.unwrap();
    let first_output =
        collect_interactive_shell_output(&mut first_channel, &shell, "first-session").await;
    assert!(first_output.contains("first-session"));
    close_completed_session_channel(&mut first_channel).await;

    let mut second_channel = session.channel_open_session().await.unwrap();
    let second_output =
        collect_interactive_shell_output(&mut second_channel, &shell, "second-session").await;
    assert!(second_output.contains("second-session"));
    close_completed_session_channel(&mut second_channel).await;

    session
        .disconnect(russh::Disconnect::ByApplication, "test complete", "en-US")
        .await
        .unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn local_ssh_proxy_accepts_repeated_sessions_over_one_client_transport() {
    let temp_dir = tempdir().unwrap();
    let allowed_private_key =
        Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let allowed_public_key = allowed_private_key.public_key().clone();
    let (client_io, server_io) = duplex(64 * 1024);
    let shell = ShellLaunch::detect_for_current_platform().unwrap();

    let server_task = tokio::spawn(run_remote_shell_server(
        server_io,
        "support-user".to_string(),
        allowed_public_key.clone(),
        temp_dir.path().to_path_buf(),
        shell.clone(),
    ));

    let upstream_session = Arc::new(RwLock::new(
        connect_authenticated_client_transport(
            client_io,
            "support-user",
            Arc::clone(&allowed_private_key),
        )
        .await
        .unwrap(),
    ));
    let proxy_listener = start_ssh_proxy_listener(
        Arc::clone(&upstream_session),
        Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap()),
        Arc::clone(&allowed_private_key),
        "support-user".to_string(),
        allowed_public_key,
    )
    .await
    .unwrap();

    let none_auth_stream = TcpStream::connect(proxy_listener.local_addr())
        .await
        .unwrap();
    assert!(
        none_authentication_succeeds(none_auth_stream, "support-user").await,
        "local SSH proxy rejected loopback none authentication"
    );

    let first_proxy_stream = TcpStream::connect(proxy_listener.local_addr())
        .await
        .unwrap();
    let first_local_client =
        connect_none_authenticated_client(first_proxy_stream, "support-user").await;
    let mut first_channel = first_local_client.channel_open_session().await.unwrap();
    let first_output =
        collect_interactive_shell_output(&mut first_channel, &shell, "proxy-first").await;
    assert!(first_output.contains("proxy-first"));
    first_local_client
        .disconnect(
            russh::Disconnect::ByApplication,
            "first proxy session complete",
            "en-US",
        )
        .await
        .unwrap();

    let second_proxy_stream = TcpStream::connect(proxy_listener.local_addr())
        .await
        .unwrap();
    let second_local_client =
        connect_none_authenticated_client(second_proxy_stream, "support-user").await;
    let mut second_channel = second_local_client.channel_open_session().await.unwrap();
    let second_output =
        collect_interactive_shell_output(&mut second_channel, &shell, "proxy-second").await;
    assert!(second_output.contains("proxy-second"));
    second_local_client
        .disconnect(
            russh::Disconnect::ByApplication,
            "second proxy session complete",
            "en-US",
        )
        .await
        .unwrap();

    drop(proxy_listener);
    {
        let session_guard = upstream_session.read().await;
        session_guard
            .disconnect(russh::Disconnect::ByApplication, "test complete", "en-US")
            .await
            .unwrap();
    }
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn local_ssh_proxy_preserves_remote_request_rejection() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let temp_dir = tempdir().unwrap();
        let key =
            Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
        let (client_io, server_io) = duplex(64 * 1024);
        let server_task = tokio::spawn(run_remote_shell_server(
            server_io,
            "support-user".to_string(),
            key.public_key().clone(),
            temp_dir.path().to_path_buf(),
            ShellLaunch::detect_for_current_platform().unwrap(),
        ));
        let upstream = Arc::new(RwLock::new(
            connect_authenticated_client_transport(client_io, "support-user", Arc::clone(&key))
                .await
                .unwrap(),
        ));
        let proxy = start_ssh_proxy_listener(
            Arc::clone(&upstream),
            Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap()),
            Arc::clone(&key),
            "support-user".to_string(),
            key.public_key().clone(),
        )
        .await
        .unwrap();
        let stream = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let local = connect_none_authenticated_client(stream, "support-user").await;
        let mut channel = local.channel_open_session().await.unwrap();
        // The remote server requires an allocated PTY before starting a shell.
        channel.request_shell(true).await.unwrap();
        let reply = channel.wait().await;
        local
            .disconnect(Disconnect::ByApplication, "test complete", "en-US")
            .await
            .unwrap();
        drop(proxy);
        upstream
            .read()
            .await
            .disconnect(Disconnect::ByApplication, "test complete", "en-US")
            .await
            .unwrap();
        server_task.await.unwrap().unwrap();
        assert!(
            matches!(reply, Some(ChannelMsg::Failure)),
            "proxy returned {reply:?}"
        );
    })
    .await
    .expect("proxy request rejection did not complete");
}

#[tokio::test]
async fn local_ssh_proxy_executes_noninteractive_commands() {
    let temp_dir = tempdir().unwrap();
    let allowed_private_key =
        Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
    let allowed_public_key = allowed_private_key.public_key().clone();
    let (client_io, server_io) = duplex(64 * 1024);
    let shell = ShellLaunch::detect_for_current_platform().unwrap();

    let server_task = tokio::spawn(run_remote_shell_server(
        server_io,
        "support-user".to_string(),
        allowed_public_key.clone(),
        temp_dir.path().to_path_buf(),
        shell.clone(),
    ));

    let upstream_session = Arc::new(RwLock::new(
        connect_authenticated_client_transport(
            client_io,
            "support-user",
            Arc::clone(&allowed_private_key),
        )
        .await
        .unwrap(),
    ));
    let proxy_listener = start_ssh_proxy_listener(
        Arc::clone(&upstream_session),
        Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap()),
        Arc::clone(&allowed_private_key),
        "support-user".to_string(),
        allowed_public_key,
    )
    .await
    .unwrap();

    let proxy_stream = TcpStream::connect(proxy_listener.local_addr())
        .await
        .unwrap();
    let local_client = connect_authenticated_client_transport(
        proxy_stream,
        "support-user",
        Arc::clone(&allowed_private_key),
    )
    .await
    .unwrap();
    let mut channel = local_client.channel_open_session().await.unwrap();
    let command = marker_exec_command(&shell, "proxy-exec");
    let (stdout, stderr, exit_status) = collect_exec_output(&mut channel, &command).await;

    assert_eq!(stderr, "");
    assert_eq!(exit_status, 0);
    assert!(stdout.contains("proxy-exec"));

    local_client
        .disconnect(
            russh::Disconnect::ByApplication,
            "proxy exec complete",
            "en-US",
        )
        .await
        .unwrap();

    drop(proxy_listener);
    {
        let session_guard = upstream_session.read().await;
        session_guard
            .disconnect(russh::Disconnect::ByApplication, "test complete", "en-US")
            .await
            .unwrap();
    }
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn local_ssh_proxy_forwards_direct_tcpip_channels_and_preserves_connect_failures() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let temp_dir = tempdir().unwrap();
        let allowed_private_key =
            Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
        let allowed_public_key = allowed_private_key.public_key().clone();
        let (client_io, server_io) = duplex(64 * 1024);
        let shell = ShellLaunch::detect_for_current_platform().unwrap();

        let server_task = tokio::spawn(run_remote_shell_server(
            server_io,
            "support-user".to_string(),
            allowed_public_key.clone(),
            temp_dir.path().to_path_buf(),
            shell.clone(),
        ));

        let upstream_session = Arc::new(RwLock::new(
            connect_authenticated_client_transport(
                client_io,
                "support-user",
                Arc::clone(&allowed_private_key),
            )
            .await
            .unwrap(),
        ));
        let proxy_listener = start_ssh_proxy_listener(
            Arc::clone(&upstream_session),
            Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap()),
            Arc::clone(&allowed_private_key),
            "support-user".to_string(),
            allowed_public_key,
        )
        .await
        .unwrap();

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut socket, _) = echo_listener.accept().await.unwrap();
            let mut request = Vec::new();
            socket.read_to_end(&mut request).await.unwrap();
            socket.write_all(&request).await.unwrap();
            socket.shutdown().await.unwrap();
        });

        let target_ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_ssh_addr = target_ssh_listener.local_addr().unwrap();
        let target_key =
            Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
        let target_public_key = target_key.public_key().clone();
        let target_dir = tempdir().unwrap();
        let target_dir_path = target_dir.path().to_path_buf();
        let target_shell = shell.clone();
        let target_ssh_task = tokio::spawn(async move {
            let (socket, _) = target_ssh_listener.accept().await.unwrap();
            run_remote_shell_server(
                socket,
                "target-user".to_string(),
                target_public_key,
                target_dir_path,
                target_shell,
            )
            .await
        });

        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let proxy_stream = TcpStream::connect(proxy_listener.local_addr())
            .await
            .unwrap();
        let local_client = connect_none_authenticated_client(proxy_stream, "support-user").await;

        // Large payload with half-close (EOF before reading echoed response).
        let payload = vec![b'z'; 256 * 1024];
        let forward = local_client
            .channel_open_direct_tcpip("127.0.0.1", u32::from(echo_addr.port()), "127.0.0.1", 43210)
            .await
            .unwrap();
        let (mut forward_reader, forward_writer) = forward.split();
        let writer_payload = payload.clone();
        let write_task = tokio::spawn(async move {
            forward_writer.data(&writer_payload[..]).await.unwrap();
            forward_writer.eof().await.unwrap();
        });
        let mut response = Vec::new();
        while let Some(message) = forward_reader.wait().await {
            match message {
                ChannelMsg::Data { data } => response.extend_from_slice(data.as_ref()),
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }
        write_task.await.unwrap();
        assert_eq!(response, payload);

        // Refused port preserves ConnectFailed and keeps the SSH connection usable.
        let refused = local_client
            .channel_open_direct_tcpip("127.0.0.1", u32::from(closed_port), "127.0.0.1", 43211)
            .await;
        assert!(
            matches!(
                refused,
                Err(russh::Error::ChannelOpenFailure(
                    ChannelOpenFailure::ConnectFailed
                ))
            ),
            "expected ConnectFailed for refused port, got {refused:?}"
        );

        // Invalid port 0 also returns ConnectFailed cleanly.
        let invalid_port = local_client
            .channel_open_direct_tcpip("127.0.0.1", 0, "127.0.0.1", 43212)
            .await;
        assert!(
            matches!(
                invalid_port,
                Err(russh::Error::ChannelOpenFailure(
                    ChannelOpenFailure::ConnectFailed
                ))
            ),
            "expected ConnectFailed for port 0, got {invalid_port:?}"
        );

        // Jump (SSH-over-direct-tcpip, as used by ssh -J / -W) to a second SSH server.
        let jump_channel = local_client
            .channel_open_direct_tcpip("127.0.0.1", u32::from(target_ssh_addr.port()), "stdio", 0)
            .await
            .unwrap();
        let jumped_client = connect_authenticated_client_transport(
            jump_channel.into_stream(),
            "target-user",
            Arc::clone(&target_key),
        )
        .await
        .unwrap();
        let mut target_exec_channel = jumped_client.channel_open_session().await.unwrap();
        let command = marker_exec_command(&shell, "jumped-over-proxy");
        let (stdout, stderr, exit_status) =
            collect_exec_output(&mut target_exec_channel, &command).await;
        assert_eq!(stderr, "");
        assert_eq!(exit_status, 0);
        assert!(stdout.contains("jumped-over-proxy"));
        jumped_client
            .disconnect(Disconnect::ByApplication, "jump complete", "en-US")
            .await
            .unwrap();

        // Regular session exec still works on the same local proxy connection.
        let mut session_channel = local_client.channel_open_session().await.unwrap();
        let command = marker_exec_command(&shell, "still-alive");
        let (stdout, stderr, exit_status) =
            collect_exec_output(&mut session_channel, &command).await;
        assert_eq!(stderr, "");
        assert_eq!(exit_status, 0);
        assert!(stdout.contains("still-alive"));

        local_client
            .disconnect(Disconnect::ByApplication, "test complete", "en-US")
            .await
            .unwrap();
        drop(proxy_listener);
        {
            let session_guard = upstream_session.read().await;
            session_guard
                .disconnect(Disconnect::ByApplication, "test complete", "en-US")
                .await
                .unwrap();
        }
        echo_task.await.unwrap();
        target_ssh_task.await.unwrap().unwrap();
        server_task.await.unwrap().unwrap();
    })
    .await
    .expect("local SSH proxy direct-tcpip test timed out");
}

#[tokio::test]
async fn local_ssh_proxy_abrupt_direct_tcpip_close_closes_remote_tcp_stream() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let temp_dir = tempdir().unwrap();
        let key =
            Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
        let (client_io, server_io) = duplex(64 * 1024);
        let server_task = tokio::spawn(run_remote_shell_server(
            server_io,
            "support-user".to_string(),
            key.public_key().clone(),
            temp_dir.path().to_path_buf(),
            ShellLaunch::detect_for_current_platform().unwrap(),
        ));
        let upstream = Arc::new(RwLock::new(
            connect_authenticated_client_transport(client_io, "support-user", Arc::clone(&key))
                .await
                .unwrap(),
        ));
        let proxy = start_ssh_proxy_listener(
            Arc::clone(&upstream),
            Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap()),
            Arc::clone(&key),
            "support-user".to_string(),
            key.public_key().clone(),
        )
        .await
        .unwrap();

        let silent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_listener.local_addr().unwrap();
        let (eof_tx, eof_rx) = tokio::sync::oneshot::channel();
        let silent_task = tokio::spawn(async move {
            let (mut socket, _) = silent_listener.accept().await.unwrap();
            let mut buf = [0_u8; 64];
            let read = socket.read(&mut buf).await.unwrap();
            let _ = eof_tx.send(read);
        });

        let stream = TcpStream::connect(proxy.local_addr()).await.unwrap();
        let local = connect_none_authenticated_client(stream, "support-user").await;
        let forward = local
            .channel_open_direct_tcpip(
                "127.0.0.1",
                u32::from(silent_addr.port()),
                "127.0.0.1",
                50000,
            )
            .await
            .unwrap();
        forward.close().await.unwrap();

        assert_eq!(eof_rx.await.unwrap(), 0);
        silent_task.await.unwrap();

        local
            .disconnect(Disconnect::ByApplication, "test complete", "en-US")
            .await
            .unwrap();
        drop(proxy);
        upstream
            .read()
            .await
            .disconnect(Disconnect::ByApplication, "test complete", "en-US")
            .await
            .unwrap();
        server_task.await.unwrap().unwrap();
    })
    .await
    .expect("abrupt direct-tcpip close did not tear down remote TCP socket");
}

#[cfg(unix)]
#[tokio::test]
async fn openssh_client_supports_local_dynamic_and_jump_forwarding() {
    use std::os::unix::fs::PermissionsExt;

    if tokio::process::Command::new("ssh")
        .arg("-V")
        .output()
        .await
        .is_err()
    {
        return;
    }

    tokio::time::timeout(Duration::from_secs(30), async {
        let temp_dir = tempdir().unwrap();
        let allowed_private_key =
            Arc::new(PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap());
        let allowed_public_key = allowed_private_key.public_key().clone();
        let (client_io, server_io) = duplex(64 * 1024);
        let shell = ShellLaunch::detect_for_current_platform().unwrap();

        let server_task = tokio::spawn(run_remote_shell_server(
            server_io,
            "support-user".to_string(),
            allowed_public_key.clone(),
            temp_dir.path().to_path_buf(),
            shell.clone(),
        ));

        let upstream_session = Arc::new(RwLock::new(
            connect_authenticated_client_transport(
                client_io,
                "support-user",
                Arc::clone(&allowed_private_key),
            )
            .await
            .unwrap(),
        ));
        let proxy_listener = start_ssh_proxy_listener(
            Arc::clone(&upstream_session),
            Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap()),
            Arc::clone(&allowed_private_key),
            "support-user".to_string(),
            allowed_public_key,
        )
        .await
        .unwrap();
        let proxy_addr = proxy_listener.local_addr();

        // Echo server accepting 2 connections (one for -L, one for -D).
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = echo_listener.accept().await.unwrap();
                let mut request = Vec::new();
                socket.read_to_end(&mut request).await.unwrap();
                socket.write_all(&request).await.unwrap();
                socket.shutdown().await.unwrap();
            }
        });

        let ssh_config_path = temp_dir.path().join("ssh_config");
        std::fs::write(
            &ssh_config_path,
            "Host *\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  GlobalKnownHostsFile /dev/null\n  LogLevel ERROR\n",
        )
        .unwrap();

        // Reserve free local ports for OpenSSH -L and -D.
        let local_fwd_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_fwd_addr = local_fwd_probe.local_addr().unwrap();
        drop(local_fwd_probe);

        let socks_fwd_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_fwd_addr = socks_fwd_probe.local_addr().unwrap();
        drop(socks_fwd_probe);

        let mut ssh_forward_child = tokio::process::Command::new("ssh")
            .args([
                "-F",
                ssh_config_path.to_str().unwrap(),
                "-N",
                "-o",
                "ExitOnForwardFailure=yes",
                "-L",
                &format!(
                    "{}:127.0.0.1:{}",
                    local_fwd_addr,
                    echo_addr.port()
                ),
                "-D",
                &socks_fwd_addr.to_string(),
                "-p",
                &proxy_addr.port().to_string(),
                "support-user@127.0.0.1",
            ])
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        // 1. Verify ssh -L
        let mut local_stream = loop {
            match TcpStream::connect(local_fwd_addr).await {
                Ok(stream) => break stream,
                Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        };
        local_stream.write_all(b"openssh-local-forward").await.unwrap();
        local_stream.shutdown().await.unwrap();
        let mut local_reply = Vec::new();
        local_stream.read_to_end(&mut local_reply).await.unwrap();
        assert_eq!(local_reply, b"openssh-local-forward");

        // 2. Verify ssh -D (SOCKS5)
        let mut socks_stream = loop {
            match TcpStream::connect(socks_fwd_addr).await {
                Ok(stream) => break stream,
                Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        };
        socks_stream
            .write_all(&[SOCKS_VERSION, 1, SOCKS_AUTH_NONE])
            .await
            .unwrap();
        let mut method_response = [0_u8; 2];
        socks_stream.read_exact(&mut method_response).await.unwrap();
        assert_eq!(method_response, [SOCKS_VERSION, SOCKS_AUTH_NONE]);
        let port_bytes = echo_addr.port().to_be_bytes();
        socks_stream
            .write_all(&[
                SOCKS_VERSION,
                SOCKS_CMD_CONNECT,
                0,
                SOCKS_ATYP_IPV4,
                127,
                0,
                0,
                1,
                port_bytes[0],
                port_bytes[1],
            ])
            .await
            .unwrap();
        let mut connect_response = [0_u8; 10];
        socks_stream.read_exact(&mut connect_response).await.unwrap();
        assert_eq!(connect_response[0], SOCKS_VERSION);
        assert_eq!(connect_response[1], SOCKS_REPLY_SUCCESS);
        socks_stream
            .write_all(b"openssh-dynamic-forward")
            .await
            .unwrap();
        socks_stream.shutdown().await.unwrap();
        let mut socks_reply = Vec::new();
        socks_stream.read_to_end(&mut socks_reply).await.unwrap();
        assert_eq!(socks_reply, b"openssh-dynamic-forward");

        let _ = ssh_forward_child.kill().await;
        let _ = ssh_forward_child.wait().await;
        echo_task.await.unwrap();

        // 3. Verify ssh -J (ProxyJump) to a second SSH server behind the provider.
        let target_ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_ssh_addr = target_ssh_listener.local_addr().unwrap();
        let target_key =
            PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let target_key_path = temp_dir.path().join("target_id_ed25519");
        std::fs::write(
            &target_key_path,
            target_key
                .to_openssh(ssh_key::LineEnding::LF)
                .unwrap()
                .as_str(),
        )
        .unwrap();
        std::fs::set_permissions(&target_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let target_public_key = target_key.public_key().clone();
        let target_dir = tempdir().unwrap();
        let target_dir_path = target_dir.path().to_path_buf();
        let target_ssh_task = tokio::spawn(async move {
            let (socket, _) = target_ssh_listener.accept().await.unwrap();
            run_remote_shell_server(
                socket,
                "target-user".to_string(),
                target_public_key,
                target_dir_path,
                shell,
            )
            .await
        });

        let jump_output = tokio::process::Command::new("ssh")
            .args([
                "-F",
                ssh_config_path.to_str().unwrap(),
                "-o",
                "IdentitiesOnly=yes",
                "-i",
                target_key_path.to_str().unwrap(),
                "-J",
                &format!("support-user@127.0.0.1:{}", proxy_addr.port()),
                "-p",
                &target_ssh_addr.port().to_string(),
                "target-user@127.0.0.1",
                "printf 'openssh-proxyjump-ok\\n'",
            ])
            .output()
            .await
            .unwrap();
        assert!(
            jump_output.status.success(),
            "ssh -J failed: status={:?}, stderr={}",
            jump_output.status,
            String::from_utf8_lossy(&jump_output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&jump_output.stdout).contains("openssh-proxyjump-ok"),
            "unexpected ssh -J stdout: {:?}",
            String::from_utf8_lossy(&jump_output.stdout)
        );
        target_ssh_task.await.unwrap().unwrap();

        drop(proxy_listener);
        {
            let session_guard = upstream_session.read().await;
            session_guard
                .disconnect(Disconnect::ByApplication, "test complete", "en-US")
                .await
                .unwrap();
        }
        server_task.await.unwrap().unwrap();
    })
    .await
    .expect("OpenSSH -L/-D/-J forwarding test timed out");
}
