use anyhow::{Context, Result};
use bytes::Bytes;
use russh::{Channel, ChannelId, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

const TCP_READ_BUFFER_BYTES: usize = 32 * 1024;

pub(super) async fn bridge_ssh_channel_with_tcp_stream<S>(
    channel: Channel<S>,
    tcp_stream: TcpStream,
    cancellation: CancellationToken,
) -> Result<()>
where
    S: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static,
{
    let (mut channel_reader, channel_writer) = channel.split();
    let (mut tcp_reader, mut tcp_writer) = tcp_stream.into_split();
    let stop = cancellation.child_token();
    let tcp_eof = CancellationToken::new();

    let tcp_to_ssh = async {
        let mut buffer = vec![0_u8; TCP_READ_BUFFER_BYTES];
        loop {
            let bytes_read = tokio::select! {
                biased;
                _ = stop.cancelled() => return Ok(()),
                result = tcp_reader.read(&mut buffer) => match result {
                    Ok(bytes_read) => bytes_read,
                    Err(error) => {
                        stop.cancel();
                        return Err(error)
                            .context("failed to read local TCP stream for SSH channel");
                    }
                },
            };
            if bytes_read == 0 {
                let eof_result = tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Ok(()),
                    result = channel_writer.eof() => result,
                };
                if let Err(error) = eof_result {
                    stop.cancel();
                    return Err(error).context("failed to send EOF to SSH channel");
                }
                tcp_eof.cancel();
                return Ok(());
            }
            let write_result = tokio::select! {
                biased;
                _ = stop.cancelled() => return Ok(()),
                result = channel_writer.data_bytes(Bytes::copy_from_slice(&buffer[..bytes_read])) => result,
            };
            if let Err(error) = write_result {
                stop.cancel();
                return Err(error).context("failed to copy local TCP data into SSH channel");
            }
        }
    };

    let ssh_to_tcp = async {
        let mut sent_eof = false;
        loop {
            let message = if sent_eof {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Ok(()),
                    _ = tcp_eof.cancelled() => return Ok(()),
                    message = channel_reader.wait() => message,
                }
            } else {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Ok(()),
                    message = channel_reader.wait() => message,
                }
            };
            match message {
                Some(ChannelMsg::Data { data }) if !sent_eof => {
                    let write_result = tokio::select! {
                        biased;
                        _ = stop.cancelled() => return Ok(()),
                        result = tcp_writer.write_all(&data) => result,
                    };
                    if let Err(error) = write_result {
                        stop.cancel();
                        return Err(error)
                            .context("failed to copy SSH channel data into local TCP stream");
                    }
                }
                Some(ChannelMsg::Eof) if !sent_eof => {
                    sent_eof = true;
                    let shutdown_result = tokio::select! {
                        biased;
                        _ = stop.cancelled() => return Ok(()),
                        result = tcp_writer.shutdown() => result,
                    };
                    if let Err(error) = shutdown_result {
                        stop.cancel();
                        return Err(error).context("failed to shut down local TCP writer");
                    }
                }
                Some(ChannelMsg::Close) | None => {
                    if !sent_eof {
                        let _ = tcp_writer.shutdown().await;
                    }
                    stop.cancel();
                    return Ok(());
                }
                Some(_) => {}
            }
        }
    };

    let (upload_result, download_result) = tokio::join!(tcp_to_ssh, ssh_to_tcp);
    let _ = channel_writer.close().await;
    upload_result?;
    download_result?;
    Ok(())
}

pub(super) async fn bridge_ssh_channels<A, B>(
    local: Channel<A>,
    remote: Channel<B>,
    cancellation: CancellationToken,
) -> Result<()>
where
    A: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static,
    B: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static,
{
    let (mut local_reader, local_writer) = local.split();
    let (mut remote_reader, remote_writer) = remote.split();
    let stop = cancellation.child_token();
    let local_eof = CancellationToken::new();
    let remote_eof = CancellationToken::new();

    let local_to_remote = relay_ssh_channel_direction(
        &mut local_reader,
        &remote_writer,
        &local_eof,
        &remote_eof,
        &stop,
        "upstream",
    );
    let remote_to_local = relay_ssh_channel_direction(
        &mut remote_reader,
        &local_writer,
        &remote_eof,
        &local_eof,
        &stop,
        "local",
    );

    let (upload_result, download_result) = tokio::join!(local_to_remote, remote_to_local);
    let _ = remote_writer.close().await;
    let _ = local_writer.close().await;
    upload_result?;
    download_result?;
    Ok(())
}

async fn relay_ssh_channel_direction<S>(
    reader: &mut ChannelReadHalf,
    writer: &ChannelWriteHalf<S>,
    own_eof: &CancellationToken,
    peer_eof: &CancellationToken,
    stop: &CancellationToken,
    direction: &str,
) -> Result<()>
where
    S: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static,
{
    let mut sent_eof = false;
    loop {
        let message = if sent_eof {
            tokio::select! {
                biased;
                _ = stop.cancelled() => return Ok(()),
                _ = peer_eof.cancelled() => return Ok(()),
                message = reader.wait() => message,
            }
        } else {
            tokio::select! {
                biased;
                _ = stop.cancelled() => return Ok(()),
                message = reader.wait() => message,
            }
        };
        match message {
            Some(ChannelMsg::Data { data }) if !sent_eof => {
                let write_result = tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Ok(()),
                    result = writer.data_bytes(data) => result,
                };
                if let Err(error) = write_result {
                    stop.cancel();
                    return Err(error)
                        .with_context(|| format!("failed to copy {direction} SSH channel data"));
                }
            }
            Some(ChannelMsg::Eof) if !sent_eof => {
                sent_eof = true;
                let eof_result = tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Ok(()),
                    result = writer.eof() => result,
                };
                if let Err(error) = eof_result {
                    stop.cancel();
                    return Err(error)
                        .with_context(|| format!("failed to send {direction} SSH channel EOF"));
                }
                own_eof.cancel();
            }
            Some(ChannelMsg::Close) | None => {
                if !sent_eof {
                    let _ = writer.eof().await;
                }
                stop.cancel();
                return Ok(());
            }
            Some(_) => {}
        }
    }
}
