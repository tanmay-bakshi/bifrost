use std::collections::HashMap;
use std::net::{Shutdown, SocketAddr, TcpStream as NativeTcpStream};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use russh::client;
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, Session};
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, RwLock, Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::debug::debug_log;

use super::common::{MAX_DIRECT_TCPIP_CHANNELS, NoopClientHandler, same_public_key};
use super::forwarding::bridge_ssh_channels;

pub(super) struct SshProxyListener {
    listen_addr: SocketAddr,
    task: JoinHandle<()>,
    cancellation: CancellationToken,
}
impl SshProxyListener {
    pub(super) fn local_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub(super) async fn shutdown(mut self) {
        self.cancellation.cancel();
        let _ = (&mut self.task).await;
    }
}

impl Drop for SshProxyListener {
    fn drop(&mut self) {
        self.cancellation.cancel();
        self.task.abort();
    }
}

fn build_ssh_proxy_server_config(host_key: &PrivateKey) -> Arc<server::Config> {
    let config = server::Config {
        auth_rejection_time: Duration::from_secs(2),
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 12,
        nodelay: true,
        keys: vec![host_key.clone()],
        ..Default::default()
    };
    Arc::new(config)
}

struct ConnectionSocket(NativeTcpStream);

impl Drop for ConnectionSocket {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

async fn run_local_ssh_proxy_connection(
    stream: TcpStream,
    config: Arc<server::Config>,
    handler: LocalSshProxyHandler,
    cancellation: CancellationToken,
) -> Result<()> {
    let native = stream.into_std()?;
    // Russh owns a background task after run_stream returns. This socket owner closes it even
    // when the enclosing future is dropped, rather than detaching an old transport epoch.
    let socket = ConnectionSocket(native.try_clone()?);
    let stream = TcpStream::from_std(native)?;
    let mut running_session = tokio::select! {
        result = server::run_stream(config, stream, handler) => {
            result.context("failed to start local SSH proxy transport")?
        }
        _ = cancellation.cancelled() => return Ok(()),
    };
    tokio::select! {
        result = &mut running_session => return result.context("local SSH proxy connection failed"),
        _ = cancellation.cancelled() => {}
    }
    drop(socket);
    running_session
        .await
        .context("local SSH proxy connection failed")
}

pub(super) async fn start_ssh_proxy_listener(
    upstream_session: Arc<RwLock<client::Handle<NoopClientHandler>>>,
    listener: Arc<TcpListener>,
    host_key: Arc<PrivateKey>,
    allowed_username: String,
    allowed_public_key: PublicKey,
) -> Result<SshProxyListener> {
    let bound_addr = listener
        .local_addr()
        .context("failed to read local SSH proxy listener address")?;
    let config = build_ssh_proxy_server_config(&host_key);
    let cancellation = CancellationToken::new();
    let cancelled = cancellation.clone();
    let direct_tcpip_permits = Arc::new(Semaphore::new(MAX_DIRECT_TCPIP_CHANNELS));
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            let accept_result = tokio::select! {
                _ = cancelled.cancelled() => break,
                result = listener.accept(), if connections.len() < 256 => result,
                _ = connections.join_next(), if !connections.is_empty() => continue,
            };
            let (stream, remote_addr) = match accept_result {
                Ok(parts) => parts,
                Err(error) => {
                    debug_log(format!("local SSH proxy accept failed: {error}"));
                    break;
                }
            };
            debug_log(format!(
                "accepted local SSH proxy client from {remote_addr}"
            ));
            let config = Arc::clone(&config);
            let connection_cancellation = cancelled.child_token();
            let handler = LocalSshProxyHandler {
                allowed_username: allowed_username.clone(),
                allow_unauthenticated: remote_addr.ip().is_loopback(),
                allowed_public_key: allowed_public_key.clone(),
                upstream_session: Arc::clone(&upstream_session),
                channels: Arc::new(AsyncMutex::new(HashMap::new())),
                direct_tcpip_permits: Arc::clone(&direct_tcpip_permits),
                cancellation: connection_cancellation.clone(),
            };
            connections.spawn(async move {
                let _cancel_on_drop = connection_cancellation.clone().drop_guard();
                if let Err(error) =
                    run_local_ssh_proxy_connection(stream, config, handler, connection_cancellation)
                        .await
                {
                    debug_log(format!("local SSH proxy connection failed: {error:#}"));
                }
            });
        }
        cancelled.cancel();
        while connections.join_next().await.is_some() {}
    });
    Ok(SshProxyListener {
        listen_addr: bound_addr,
        task,
        cancellation,
    })
}

struct ProxiedSessionChannel {
    upstream_writer: Arc<ChannelWriteHalf<client::Msg>>,
    replies: Arc<AsyncMutex<mpsc::Receiver<bool>>>,
}

struct LocalSshProxyHandler {
    allowed_username: String,
    allow_unauthenticated: bool,
    allowed_public_key: PublicKey,
    upstream_session: Arc<RwLock<client::Handle<NoopClientHandler>>>,
    channels: Arc<AsyncMutex<HashMap<ChannelId, ProxiedSessionChannel>>>,
    direct_tcpip_permits: Arc<Semaphore>,
    cancellation: CancellationToken,
}

impl LocalSshProxyHandler {
    async fn upstream_writer(
        &self,
        channel: ChannelId,
    ) -> Option<Arc<ChannelWriteHalf<client::Msg>>> {
        let guard = self.channels.lock().await;
        guard
            .get(&channel)
            .map(|state| Arc::clone(&state.upstream_writer))
    }
    async fn finish_request(&self, channel: ChannelId, session: &mut Session) -> Result<()> {
        let replies = self
            .channels
            .lock()
            .await
            .get(&channel)
            .map(|state| state.replies.clone());
        let accepted = match replies {
            Some(replies) => tokio::select! {
                _ = self.cancellation.cancelled() => false,
                result = async { replies.lock().await.recv().await } => result.unwrap_or(false),
            },
            None => false,
        };
        if accepted {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }
}

async fn relay_ssh_session_to_local_client(
    local_channel: ChannelId,
    mut upstream_reader: ChannelReadHalf,
    local_handle: server::Handle,
    channels: Arc<AsyncMutex<HashMap<ChannelId, ProxiedSessionChannel>>>,
    replies: mpsc::Sender<bool>,
) {
    loop {
        let message = upstream_reader.wait().await;
        let Some(message) = message else {
            break;
        };
        match message {
            ChannelMsg::Data { data } => match local_handle.data(local_channel, data).await {
                Ok(()) => {}
                Err(_) => break,
            },
            ChannelMsg::ExtendedData { data, ext } => {
                match local_handle.extended_data(local_channel, ext, data).await {
                    Ok(()) => {}
                    Err(_) => break,
                }
            }
            ChannelMsg::Success => {
                if replies.send(true).await.is_err() {
                    break;
                }
            }
            ChannelMsg::Failure => {
                if replies.send(false).await.is_err() {
                    break;
                }
            }
            ChannelMsg::Eof => {
                let _ = local_handle.eof(local_channel).await;
            }
            ChannelMsg::Close => {
                let _ = local_handle.close(local_channel).await;
                break;
            }
            ChannelMsg::ExitStatus { exit_status } => {
                let _ = local_handle
                    .exit_status_request(local_channel, exit_status)
                    .await;
            }
            ChannelMsg::ExitSignal {
                signal_name,
                core_dumped,
                error_message,
                lang_tag,
            } => {
                let _ = local_handle
                    .exit_signal_request(
                        local_channel,
                        signal_name,
                        core_dumped,
                        error_message,
                        lang_tag,
                    )
                    .await;
            }
            _ => {}
        }
    }
    drop(replies);
    let mut guard = channels.lock().await;
    guard.remove(&local_channel);
}

impl server::Handler for LocalSshProxyHandler {
    type Error = anyhow::Error;

    async fn auth_none(&mut self, username: &str) -> Result<Auth, Self::Error> {
        if self.allow_unauthenticated && username == self.allowed_username {
            debug_log(format!("accepted local SSH proxy none auth for {username}"));
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn auth_publickey_offered(
        &mut self,
        username: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if username == self.allowed_username
            && same_public_key(public_key, &self.allowed_public_key)
        {
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        username: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if username == self.allowed_username
            && same_public_key(public_key, &self.allowed_public_key)
        {
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let local_channel = channel.id();
        let upstream_channel = {
            let session_guard = self.upstream_session.read().await;
            session_guard.channel_open_session().await
        };
        let upstream_channel = match upstream_channel {
            Ok(channel) => channel,
            Err(error) => {
                debug_log(format!(
                    "failed to open upstream session channel for {local_channel:?}: {error}"
                ));
                return Ok(());
            }
        };
        let (upstream_reader, upstream_writer) = upstream_channel.split();
        let upstream_writer = Arc::new(upstream_writer);
        let (reply_sender, reply_receiver) = mpsc::channel(1);
        {
            let mut guard = self.channels.lock().await;
            guard.insert(
                local_channel,
                ProxiedSessionChannel {
                    upstream_writer: Arc::clone(&upstream_writer),
                    replies: Arc::new(AsyncMutex::new(reply_receiver)),
                },
            );
        }
        let local_handle = session.handle();
        let channels = Arc::clone(&self.channels);
        tokio::spawn(async move {
            relay_ssh_session_to_local_client(
                local_channel,
                upstream_reader,
                local_handle,
                channels,
                reply_sender,
            )
            .await;
        });
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if u16::try_from(port_to_connect)
            .ok()
            .filter(|port| *port != 0)
            .is_none()
        {
            debug_log(format!(
                "rejecting local direct-tcpip request with invalid port {port_to_connect}"
            ));
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        }
        let Ok(permit) = Arc::clone(&self.direct_tcpip_permits).try_acquire_owned() else {
            debug_log(format!(
                "rejecting local direct-tcpip request {host_to_connect}:{port_to_connect}: channel limit reached"
            ));
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        };
        let host_to_connect = host_to_connect.to_string();
        let originator_address = originator_address.to_string();
        let upstream_session = Arc::clone(&self.upstream_session);
        let cancellation = self.cancellation.clone();
        tokio::spawn(async move {
            let _permit = permit;
            debug_log(format!(
                "forwarding local direct-tcpip request {host_to_connect}:{port_to_connect} from \
                 {originator_address}:{originator_port}"
            ));
            let upstream_channel = tokio::select! {
                _ = cancellation.cancelled() => {
                    reply.reject(ChannelOpenFailure::ConnectFailed).await;
                    return;
                }
                result = async {
                    let session_guard = upstream_session.read().await;
                    session_guard
                        .channel_open_direct_tcpip(
                            host_to_connect.clone(),
                            port_to_connect,
                            originator_address.clone(),
                            originator_port,
                        )
                        .await
                } => result,
            };
            let upstream_channel = match upstream_channel {
                Ok(channel) => channel,
                Err(russh::Error::ChannelOpenFailure(reason)) => {
                    debug_log(format!(
                        "upstream rejected direct-tcpip {host_to_connect}:{port_to_connect}: {reason:?}"
                    ));
                    reply.reject(reason).await;
                    return;
                }
                Err(error) => {
                    debug_log(format!(
                        "failed to open upstream direct-tcpip {host_to_connect}:{port_to_connect}: {error}"
                    ));
                    reply.reject(ChannelOpenFailure::ConnectFailed).await;
                    return;
                }
            };
            reply.accept().await;
            if let Err(error) = bridge_ssh_channels(channel, upstream_channel, cancellation).await {
                debug_log(format!(
                    "local direct-tcpip bridge for {host_to_connect}:{port_to_connect} failed: {error:#}"
                ));
            }
        });
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(upstream_writer) = self.upstream_writer(channel).await else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if let Err(error) = upstream_writer
            .request_pty(
                true, term, col_width, row_height, pix_width, pix_height, modes,
            )
            .await
        {
            debug_log(format!(
                "failed to forward PTY request for {channel:?}: {error}"
            ));
            session.channel_failure(channel)?;
            return Ok(());
        }
        self.finish_request(channel, session).await
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(upstream_writer) = self.upstream_writer(channel).await else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if let Err(error) = upstream_writer
            .set_env(true, variable_name, variable_value)
            .await
        {
            debug_log(format!(
                "failed to forward env request for {channel:?}: {variable_name}={variable_value}: {error}"
            ));
            session.channel_failure(channel)?;
            return Ok(());
        }
        self.finish_request(channel, session).await
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(upstream_writer) = self.upstream_writer(channel).await else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if let Err(error) = upstream_writer.request_shell(true).await {
            debug_log(format!(
                "failed to forward shell request for {channel:?}: {error}"
            ));
            session.channel_failure(channel)?;
            return Ok(());
        }
        self.finish_request(channel, session).await
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(upstream_writer) = self.upstream_writer(channel).await else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if let Err(error) = upstream_writer.exec(true, data.to_vec()).await {
            debug_log(format!(
                "failed to forward exec request for {channel:?}: {error}"
            ));
            session.channel_failure(channel)?;
            return Ok(());
        }
        self.finish_request(channel, session).await
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(upstream_writer) = self.upstream_writer(channel).await else {
            return Ok(());
        };
        upstream_writer
            .data(data)
            .await
            .context("failed to forward channel data upstream")
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(upstream_writer) = self.upstream_writer(channel).await else {
            return Ok(());
        };
        let _ = upstream_writer.eof().await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let removed = {
            let mut guard = self.channels.lock().await;
            guard.remove(&channel)
        };
        if let Some(state) = removed {
            let _ = state.upstream_writer.close().await;
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(upstream_writer) = self.upstream_writer(channel).await else {
            return Ok(());
        };
        upstream_writer
            .window_change(col_width, row_height, pix_width, pix_height)
            .await
            .context("failed to forward terminal resize upstream")
    }
}
