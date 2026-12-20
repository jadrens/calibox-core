//! Tokio adapter for the synchronous REALITY record layer.
use crate::vision::Switch;
use bytes::{Buf, BytesMut};
use calibox_reality::{RealityClientConnection, RealityServerConnection};
use std::{
    io::{self, Read, Write},
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};

pub enum Connection {
    Client(RealityClientConnection),
    Server(RealityServerConnection),
}

// Both codecs have the same rustls-style API but different handshake states.
macro_rules! codec {
    ($conn:expr, $name:ident => $body:expr) => {
        match $conn {
            Connection::Client($name) => $body,
            Connection::Server($name) => $body,
        }
    };
}

impl Connection {
    fn feed(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            codec!(&mut *self, conn => {
                if conn.read_tls(&mut bytes)? == 0 {return Err(io::ErrorKind::UnexpectedEof.into())}
                conn.process_new_packets()?;
            });
        }
        Ok(())
    }

    pub async fn handshake(self, socket: TcpStream) -> io::Result<Transport> {
        self.resume(Box::new(socket), &[]).await
    }

    /// Like [`Self::handshake`], with `received` already read from `socket`.
    pub async fn resume(
        mut self,
        mut socket: calibox_transport::Stream,
        received: &[u8],
    ) -> io::Result<Transport> {
        let mut output = Vec::new();
        let mut header = [0; 5];
        let mut input = Vec::new();
        let mut raw = BytesMut::from(received);
        loop {
            output.clear();
            codec!(&mut self, conn => {
                while conn.wants_write() {conn.write_tls(&mut output)?;}
            });
            socket.write_all(&output).await?;
            if !codec!(&self, conn => conn.is_handshaking()) {
                break;
            }
            // Records already received come first, one at a time, so that
            // application records behind the handshake stay undecrypted.
            if raw.len() >= 5 {
                let n = 5 + u16::from_be_bytes([raw[3], raw[4]]) as usize;
                if !(6..=16645).contains(&n) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                while raw.len() < n {
                    if socket.read_buf(&mut raw).await? == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                }
                let record = raw.split_to(n);
                self.feed(&record)?;
                continue;
            }
            if !raw.is_empty() {
                if socket.read_buf(&mut raw).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                continue;
            }
            socket.read_exact(&mut header).await?;
            let n = u16::from_be_bytes([header[3], header[4]]) as usize;
            if !(1..=16640).contains(&n) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            input.resize(5 + n, 0);
            input[..5].copy_from_slice(&header);
            socket.read_exact(&mut input[5..]).await?;
            self.feed(&input)?;
        }
        output.clear();
        Ok(Transport {
            socket,
            conn: self,
            output,
            offset: 0,
            closed: false,
            raw,
            read_scratch: vec![0u8; 16384],
            direct: false,
            switch: Arc::default(),
        })
    }
}

pub struct Transport {
    socket: calibox_transport::Stream,
    conn: Connection,
    output: Vec<u8>,
    offset: usize,
    closed: bool,
    // Undecrypted bytes. The codec only ever receives one complete record, so a
    // Vision direct switch can hand everything after that record to the reader.
    raw: BytesMut,
    read_scratch: Vec<u8>,
    direct: bool,
    switch: Arc<Switch>,
}

impl Transport {
    /// Independent Tokio registration for the writer after Vision switches to raw TCP.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn duplicate_socket(&self) -> io::Result<TcpStream> {
        use std::os::fd::AsFd;
        let socket = (&*self.socket as &dyn std::any::Any)
            .downcast_ref::<TcpStream>()
            .ok_or(io::ErrorKind::Unsupported)?;
        TcpStream::from_std(socket.as_fd().try_clone_to_owned()?.into())
    }

    /// Shared flags that move each direction below the REALITY record layer.
    pub fn switch(&self) -> Arc<Switch> {
        self.switch.clone()
    }
    fn fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self {
            socket,
            raw,
            read_scratch,
            ..
        } = self;
        let mut input = ReadBuf::new(read_scratch);
        ready!(Pin::new(socket).poll_read(cx, &mut input))?;
        if input.filled().is_empty() {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        raw.extend_from_slice(input.filled());
        Poll::Ready(Ok(()))
    }
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.offset < self.output.len() {
            let n = ready!(Pin::new(&mut self.socket).poll_write(cx, &self.output[self.offset..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.offset += n;
        }
        self.offset = 0;
        self.output.clear();
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Transport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.switch.read.load(Ordering::Acquire) {
            if !this.direct {
                // Plaintext decrypted after the direct frame has no defined meaning.
                let mut probe = [0; 1];
                let pending = codec!(&mut this.conn, conn => conn.reader().read(&mut probe));
                if matches!(pending, Ok(n) if n > 0) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "outer TLS data after Vision direct switch",
                    )));
                }
                this.direct = true;
            }
            if !this.raw.is_empty() {
                let n = this.raw.len().min(dst.remaining());
                dst.put_slice(&this.raw[..n]);
                this.raw.advance(n);
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.socket).poll_read(cx, dst);
        }
        loop {
            let n = codec!(&mut this.conn, conn => conn.reader().read(dst.initialize_unfilled()));
            match n {
                Ok(n) => {
                    dst.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }
            let size = match this.raw.get(..5) {
                Some(header) => 5 + u16::from_be_bytes([header[3], header[4]]) as usize,
                None => 5,
            };
            if size > 5 + 16640 || (size == 5 && this.raw.len() >= 5) {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            if this.raw.len() < size || this.raw.len() < 5 {
                ready!(this.fill(cx))?;
                continue;
            }
            let record = this.raw.split_to(size);
            this.conn.feed(&record)?;
        }
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.drain(cx))?;
        if this.switch.write.load(Ordering::Acquire) {
            return Pin::new(&mut this.socket).poll_write(cx, data);
        }
        let n = codec!(&mut this.conn, conn => {
            let n = conn.writer().write(&data[..data.len().min(16384)])?;
            conn.write_tls(&mut this.output)?;
            n
        });
        if let Poll::Ready(result) = this.drain(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().drain(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.closed && this.switch.write.load(Ordering::Acquire) {
            // The peer reads raw bytes now; an outer close_notify would corrupt them.
            this.closed = true;
        }
        if !this.closed {
            codec!(&mut this.conn, conn => {
                conn.send_close_notify();
                conn.write_tls(&mut this.output)?;
            });
            this.closed = true;
        }
        ready!(this.drain(cx))?;
        Pin::new(&mut this.socket).poll_shutdown(cx)
    }
}
