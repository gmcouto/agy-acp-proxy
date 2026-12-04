//! Bounded NDJSON envelope framing over duplex Tokio async byte streams.

use futures_util::{SinkExt as _, StreamExt as _};
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf, split};
use tokio_util::codec::{FramedRead, FramedWrite, LinesCodec, LinesCodecError};

use agy_proxy_core::IpcEnvelope;

use crate::error::IpcError;

/// Maximum permitted NDJSON line length (`16 MiB`) for local IPC frames.
pub const MAX_IPC_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Bounded NDJSON frame reader over an async stream read half.
pub struct IpcFrameReader<R> {
    inner: FramedRead<R, LinesCodec>,
    max_line_bytes: usize,
}

impl<R: AsyncRead + Unpin> IpcFrameReader<R> {
    /// Creates a bounded NDJSON reader.
    pub fn new(reader: R, max_line_bytes: usize) -> Self {
        Self {
            inner: FramedRead::new(reader, LinesCodec::new_with_max_length(max_line_bytes)),
            max_line_bytes,
        }
    }

    /// Reads and decodes the next [`IpcEnvelope`], returning `Ok(None)` on clean EOF.
    pub async fn next_envelope(&mut self) -> Result<Option<IpcEnvelope>, IpcError> {
        match self.inner.next().await {
            None => Ok(None),
            Some(Err(err)) => Err(map_lines_codec_err(err, self.max_line_bytes)),
            Some(Ok(line)) => {
                if line.trim().is_empty() {
                    return Err(IpcError::Protocol(
                        "received empty NDJSON IPC frame".to_owned(),
                    ));
                }
                let envelope: IpcEnvelope = serde_json::from_str(&line)?;
                Ok(Some(envelope))
            }
        }
    }
}

/// Bounded NDJSON frame writer over an async stream write half.
pub struct IpcFrameWriter<W> {
    inner: FramedWrite<W, LinesCodec>,
    max_line_bytes: usize,
}

impl<W: AsyncWrite + Unpin> IpcFrameWriter<W> {
    /// Creates a bounded NDJSON writer.
    pub fn new(writer: W, max_line_bytes: usize) -> Self {
        Self {
            inner: FramedWrite::new(writer, LinesCodec::new_with_max_length(max_line_bytes)),
            max_line_bytes,
        }
    }

    /// Serializes, bounds-checks, writes, and flushes one [`IpcEnvelope`] line.
    pub async fn send_envelope(&mut self, envelope: &IpcEnvelope) -> Result<(), IpcError> {
        let serialized = serde_json::to_string(envelope)?;
        if serialized.len() > self.max_line_bytes {
            return Err(IpcError::Protocol(format!(
                "outbound IPC NDJSON frame ({} bytes) exceeds {} byte limit",
                serialized.len(),
                self.max_line_bytes
            )));
        }
        self.inner
            .send(serialized)
            .await
            .map_err(|err| map_lines_codec_err(err, self.max_line_bytes))
    }
}

/// Splits any duplex `AsyncRead + AsyncWrite` stream into bounded NDJSON reader and writer halves.
pub fn split_ipc_stream<S>(
    stream: S,
    max_line_bytes: usize,
) -> (IpcFrameReader<ReadHalf<S>>, IpcFrameWriter<WriteHalf<S>>)
where
    S: AsyncRead + AsyncWrite,
{
    let (read_half, write_half) = split(stream);
    (
        IpcFrameReader::new(read_half, max_line_bytes),
        IpcFrameWriter::new(write_half, max_line_bytes),
    )
}

fn map_lines_codec_err(err: LinesCodecError, max_line_bytes: usize) -> IpcError {
    match err {
        LinesCodecError::MaxLineLengthExceeded => IpcError::Protocol(format!(
            "IPC NDJSON frame exceeds {max_line_bytes} byte limit"
        )),
        LinesCodecError::Io(io_err) => IpcError::Io(io_err),
    }
}
