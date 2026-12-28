//! Per-stream credit-based flow control preventing slow readers from causing
//! unbounded buffering or head-of-line blocking across streams.

use std::collections::HashMap;

use crate::AgentProtoError;

/// Default initial flow-control window per stream (256 KiB).
pub const DEFAULT_STREAM_WINDOW_BYTES: u32 = 256 * 1024;

/// Maximum concurrent active streams per connection.
pub const MAX_ACTIVE_STREAMS: usize = 128;

#[derive(Debug, Clone, Copy)]
struct StreamState {
    send_credit: u32,
    recv_credit: u32,
}

/// Tracks independent send and receive byte credits for multiplexed streams.
#[derive(Debug, Clone)]
pub struct StreamFlowControl {
    initial_window: u32,
    streams: HashMap<u32, StreamState>,
}

impl Default for StreamFlowControl {
    fn default() -> Self {
        Self::new(DEFAULT_STREAM_WINDOW_BYTES)
    }
}

impl StreamFlowControl {
    /// Create a flow controller with `initial_window` bytes per stream.
    #[must_use]
    pub fn new(initial_window: u32) -> Self {
        Self {
            initial_window,
            streams: HashMap::new(),
        }
    }

    /// Open a new stream with fresh send and receive credit windows.
    pub fn open_stream(&mut self, stream: u32) -> Result<(), AgentProtoError> {
        if self.streams.contains_key(&stream) {
            return Err(AgentProtoError::FlowControl { stream });
        }
        if self.streams.len() >= MAX_ACTIVE_STREAMS {
            return Err(AgentProtoError::TooManyStreams);
        }
        self.streams.insert(
            stream,
            StreamState {
                send_credit: self.initial_window,
                recv_credit: self.initial_window,
            },
        );
        Ok(())
    }

    /// Close and forget `stream`.
    pub fn close_stream(&mut self, stream: u32) {
        self.streams.remove(&stream);
    }

    /// Number of currently tracked streams.
    #[must_use]
    pub fn active_streams(&self) -> usize {
        self.streams.len()
    }

    /// Remaining send credit on `stream`.
    #[must_use]
    pub fn send_credit(&self, stream: u32) -> Option<u32> {
        self.streams.get(&stream).map(|s| s.send_credit)
    }

    /// Remaining receive credit on `stream`.
    #[must_use]
    pub fn recv_credit(&self, stream: u32) -> Option<u32> {
        self.streams.get(&stream).map(|s| s.recv_credit)
    }

    /// Consume `bytes` of send credit before transmitting a `Data` frame.
    /// Returns `Err(FlowControl)` if insufficient credit remains (slow reader).
    pub fn consume_send(&mut self, stream: u32, bytes: usize) -> Result<(), AgentProtoError> {
        let len = u32::try_from(bytes).map_err(|_| AgentProtoError::ChunkTooLarge)?;
        let state = self
            .streams
            .get_mut(&stream)
            .ok_or(AgentProtoError::FlowControl { stream })?;
        if len > state.send_credit {
            return Err(AgentProtoError::FlowControl { stream });
        }
        state.send_credit -= len;
        Ok(())
    }

    /// Apply an incoming `Credit` replenishment from the peer.
    pub fn add_send_credit(&mut self, stream: u32, bytes: u32) -> Result<(), AgentProtoError> {
        if bytes == 0 {
            return Err(AgentProtoError::FlowControl { stream });
        }
        let state = self
            .streams
            .get_mut(&stream)
            .ok_or(AgentProtoError::FlowControl { stream })?;
        let next = state
            .send_credit
            .checked_add(bytes)
            .ok_or(AgentProtoError::FlowControl { stream })?;
        if next > self.initial_window.saturating_mul(2) {
            return Err(AgentProtoError::FlowControl { stream });
        }
        state.send_credit = next;
        Ok(())
    }

    /// Record `bytes` received from the peer on `stream`; fails if the peer
    /// exceeded our advertised receive window.
    pub fn consume_recv(&mut self, stream: u32, bytes: usize) -> Result<(), AgentProtoError> {
        let len = u32::try_from(bytes).map_err(|_| AgentProtoError::ChunkTooLarge)?;
        let state = self
            .streams
            .get_mut(&stream)
            .ok_or(AgentProtoError::FlowControl { stream })?;
        if len > state.recv_credit {
            return Err(AgentProtoError::FlowControl { stream });
        }
        state.recv_credit -= len;
        Ok(())
    }

    /// Replenish our receive window after the local consumer drains `bytes`,
    /// returning the credit amount to advertise back to the peer.
    pub fn release_recv(&mut self, stream: u32, bytes: u32) -> Result<u32, AgentProtoError> {
        let state = self
            .streams
            .get_mut(&stream)
            .ok_or(AgentProtoError::FlowControl { stream })?;
        let next = state
            .recv_credit
            .checked_add(bytes)
            .ok_or(AgentProtoError::FlowControl { stream })?;
        if next > self.initial_window {
            return Err(AgentProtoError::FlowControl { stream });
        }
        state.recv_credit = next;
        Ok(bytes)
    }
}
