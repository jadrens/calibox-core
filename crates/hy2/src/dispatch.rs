// SPDX-License-Identifier: MIT
// Adapted from hyperium/h3 (h3-quinn), Copyright (c) 2020 h3 authors. See ../LICENSE-MIT-h3.
//! HTTP/3 QUIC connection/stream wrapper supporting prefix-preserving 0-RTT dispatch.
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{self, Poll, ready},
};

use bytes::{Buf, Bytes};
use h3::{
    error::Code,
    quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf},
};
use quinn::{ReadError, VarInt};
use tokio::sync::mpsc;

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + Sync>>;

pub struct ServerRecv {
    stream: quinn::RecvStream,
    prefix: Bytes,
}

impl ServerRecv {
    pub fn new(stream: quinn::RecvStream, prefix: Bytes) -> Self {
        Self { stream, prefix }
    }
}

impl quic::RecvStream for ServerRecv {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if !self.prefix.is_empty() {
            return Poll::Ready(Ok(Some(std::mem::take(&mut self.prefix))));
        }
        let chunk = {
            let mut read_chunk = std::pin::pin!(self.stream.read_chunk(usize::MAX, true));
            ready!(read_chunk.as_mut().poll(cx))
        };
        Poll::Ready(Ok(chunk
            .map_err(convert_read_error_to_stream_error)?
            .map(|c| c.bytes)))
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.prefix.clear();
        self.stream
            .stop(VarInt::from_u64(error_code).unwrap_or(VarInt::MAX))
            .ok();
    }

    fn recv_id(&self) -> StreamId {
        let num: u64 = self.stream.id().into();
        num.try_into().expect("invalid stream id")
    }
}

pub struct ServerSend<B: Buf> {
    stream: quinn::SendStream,
    writing: Option<WriteBuf<B>>,
}

impl<B: Buf> ServerSend<B> {
    fn new(stream: quinn::SendStream) -> Self {
        Self {
            stream,
            writing: None,
        }
    }
}

impl<B: Buf> quic::SendStream<B> for ServerSend<B> {
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(ref mut data) = self.writing {
            while data.has_remaining() {
                let stream = Pin::new(&mut self.stream);
                let written = ready!(stream.poll_write(cx, data.chunk()))
                    .map_err(convert_write_error_to_stream_error)?;
                data.advance(written);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn poll_finish(
        &mut self,
        _cx: &mut task::Context<'_>,
    ) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(
            self.stream
                .finish()
                .map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))),
        )
    }

    fn reset(&mut self, reset_code: u64) {
        let _ = self
            .stream
            .reset(VarInt::from_u64(reset_code).unwrap_or(VarInt::MAX));
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "internal error in the http stack".to_string(),
                ),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn send_id(&self) -> StreamId {
        let num: u64 = self.stream.id().into();
        num.try_into().expect("invalid stream id")
    }
}

impl<B: Buf> quic::SendStreamUnframed<B> for ServerSend<B> {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut task::Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        if self.writing.is_some() {
            panic!("poll_send called while send stream is not ready");
        }
        let s = Pin::new(&mut self.stream);
        match ready!(s.poll_write(cx, buf.chunk())) {
            Ok(written) => {
                buf.advance(written);
                Poll::Ready(Ok(written))
            }
            Err(err) => Poll::Ready(Err(convert_write_error_to_stream_error(err))),
        }
    }
}

pub struct ServerBidi<B: Buf> {
    send: ServerSend<B>,
    recv: ServerRecv,
}

impl<B: Buf> ServerBidi<B> {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream, prefix: Bytes) -> Self {
        Self {
            send: ServerSend::new(send),
            recv: ServerRecv::new(recv, prefix),
        }
    }
}

impl<B: Buf> quic::BidiStream<B> for ServerBidi<B> {
    type SendStream = ServerSend<B>;
    type RecvStream = ServerRecv;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl<B: Buf> quic::RecvStream for ServerBidi<B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl<B: Buf> quic::SendStream<B> for ServerBidi<B> {
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn poll_finish(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl<B: Buf> quic::SendStreamUnframed<B> for ServerBidi<B> {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut task::Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.send.poll_send(cx, buf)
    }
}

pub struct DispatchConn {
    conn: quinn::Connection,
    bi_rx: mpsc::Receiver<Result<ServerBidi<Bytes>, ConnectionErrorIncoming>>,
    incoming_uni: Option<BoxFuture<Result<quinn::RecvStream, quinn::ConnectionError>>>,
    opening_bi:
        Option<BoxFuture<Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>>>,
    opening_uni: Option<BoxFuture<Result<quinn::SendStream, quinn::ConnectionError>>>,
}

impl DispatchConn {
    pub fn new(
        conn: quinn::Connection,
        bi_rx: mpsc::Receiver<Result<ServerBidi<Bytes>, ConnectionErrorIncoming>>,
    ) -> Self {
        Self {
            conn,
            bi_rx,
            incoming_uni: None,
            opening_bi: None,
            opening_uni: None,
        }
    }
}

pub struct DispatchOpenStreams {
    conn: quinn::Connection,
    opening_bi:
        Option<BoxFuture<Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>>>,
    opening_uni: Option<BoxFuture<Result<quinn::SendStream, quinn::ConnectionError>>>,
}

impl Clone for DispatchOpenStreams {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

impl quic::Connection<Bytes> for DispatchConn {
    type RecvStream = ServerRecv;
    type OpenStreams = DispatchOpenStreams;

    fn poll_accept_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        match ready!(self.bi_rx.poll_recv(cx)) {
            Some(item) => Poll::Ready(item),
            // Once auth completes and drops the sender, keep HTTP/3 control alive.
            None => Poll::Pending,
        }
    }

    fn poll_accept_recv(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let fut = self.incoming_uni.get_or_insert_with(|| {
            let conn = self.conn.clone();
            Box::pin(async move { conn.accept_uni().await })
        });
        let res = ready!(fut.as_mut().poll(cx));
        self.incoming_uni = None;
        Poll::Ready(Ok(ServerRecv::new(
            res.map_err(convert_connection_error)?,
            Bytes::new(),
        )))
    }

    fn opener(&self) -> Self::OpenStreams {
        DispatchOpenStreams {
            conn: self.conn.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

fn poll_open_bi_with(
    conn: &quinn::Connection,
    slot: &mut Option<
        BoxFuture<Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>>,
    >,
    cx: &mut task::Context<'_>,
) -> Poll<Result<ServerBidi<Bytes>, StreamErrorIncoming>> {
    let fut = slot.get_or_insert_with(|| {
        let conn = conn.clone();
        Box::pin(async move { conn.open_bi().await })
    });
    let res = ready!(fut.as_mut().poll(cx));
    *slot = None;
    let (send, recv) = res.map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: convert_connection_error(e),
    })?;
    Poll::Ready(Ok(ServerBidi::new(send, recv, Bytes::new())))
}

fn poll_open_uni_with(
    conn: &quinn::Connection,
    slot: &mut Option<BoxFuture<Result<quinn::SendStream, quinn::ConnectionError>>>,
    cx: &mut task::Context<'_>,
) -> Poll<Result<ServerSend<Bytes>, StreamErrorIncoming>> {
    let fut = slot.get_or_insert_with(|| {
        let conn = conn.clone();
        Box::pin(async move { conn.open_uni().await })
    });
    let res = ready!(fut.as_mut().poll(cx));
    *slot = None;
    let send = res.map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: convert_connection_error(e),
    })?;
    Poll::Ready(Ok(ServerSend::new(send)))
}

impl quic::OpenStreams<Bytes> for DispatchConn {
    type BidiStream = ServerBidi<Bytes>;
    type SendStream = ServerSend<Bytes>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        poll_open_bi_with(&self.conn, &mut self.opening_bi, cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        poll_open_uni_with(&self.conn, &mut self.opening_uni, cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(
            VarInt::from_u64(code.value()).expect("error code VarInt"),
            reason,
        );
    }
}

impl quic::OpenStreams<Bytes> for DispatchOpenStreams {
    type BidiStream = ServerBidi<Bytes>;
    type SendStream = ServerSend<Bytes>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        poll_open_bi_with(&self.conn, &mut self.opening_bi, cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        poll_open_uni_with(&self.conn, &mut self.opening_uni, cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(
            VarInt::from_u64(code.value()).expect("error code VarInt"),
            reason,
        );
    }
}

pub fn convert_connection_error(e: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match e {
        quinn::ConnectionError::ApplicationClosed(application_close) => {
            ConnectionErrorIncoming::ApplicationClose {
                error_code: application_close.error_code.into(),
            }
        }
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        error @ quinn::ConnectionError::VersionMismatch
        | error @ quinn::ConnectionError::Reset
        | error @ quinn::ConnectionError::LocallyClosed
        | error @ quinn::ConnectionError::CidsExhausted
        | error @ quinn::ConnectionError::TransportError(_)
        | error @ quinn::ConnectionError::ConnectionClosed(_) => {
            ConnectionErrorIncoming::Undefined(Arc::new(error))
        }
    }
}

fn convert_read_error_to_stream_error(error: ReadError) -> StreamErrorIncoming {
    match error {
        ReadError::Reset(var_int) => StreamErrorIncoming::StreamTerminated {
            error_code: var_int.into_inner(),
        },
        ReadError::ConnectionLost(connection_error) => {
            StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(connection_error),
            }
        }
        error @ ReadError::ClosedStream | error @ ReadError::ZeroRttRejected => {
            StreamErrorIncoming::Unknown(Box::new(error))
        }
        ReadError::IllegalOrderedRead => panic!("h3-quinn only performs ordered reads"),
    }
}

fn convert_write_error_to_stream_error(error: quinn::WriteError) -> StreamErrorIncoming {
    match error {
        quinn::WriteError::Stopped(var_int) => StreamErrorIncoming::StreamTerminated {
            error_code: var_int.into_inner(),
        },
        quinn::WriteError::ConnectionLost(connection_error) => {
            StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(connection_error),
            }
        }
        error @ quinn::WriteError::ClosedStream | error @ quinn::WriteError::ZeroRttRejected => {
            StreamErrorIncoming::Unknown(Box::new(error))
        }
    }
}
