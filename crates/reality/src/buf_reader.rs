// SPDX-License-Identifier: MIT
// Adapted from cfal/shoes 0.3.2, Copyright (c) 2021-2023 Alex Lau. See ../LICENSE.
/// Read slices similar to std::io::Cursor with byteorder extension
pub struct BufReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BufReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn read_u8(&mut self) -> std::io::Result<u8> {
        if self.pos >= self.buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Read past end of buffer",
            ));
        }
        let value = self.buf[self.pos];
        self.pos += 1;
        Ok(value)
    }

    pub fn read_u16_be(&mut self) -> std::io::Result<u16> {
        if self.pos + 1 >= self.buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Read past end of buffer",
            ));
        }
        let value = u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Ok(value)
    }

    pub fn read_u24_be(&mut self) -> std::io::Result<u32> {
        if self.pos + 2 >= self.buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Read past end of buffer",
            ));
        }
        let value = u32::from_be_bytes([
            0,
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
        ]);
        self.pos += 3;
        Ok(value)
    }

    pub fn read_slice(&mut self, len: usize) -> std::io::Result<&'a [u8]> {
        let Some(end) = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.buf.len())
        else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Read past end of buffer",
            ));
        };
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn skip(&mut self, amount: usize) -> std::io::Result<()> {
        let Some(end) = self
            .pos
            .checked_add(amount)
            .filter(|&end| end <= self.buf.len())
        else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Read past end of buffer",
            ));
        };
        self.pos = end;
        Ok(())
    }
}
