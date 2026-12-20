// SPDX-License-Identifier: AGPL-3.0-or-later
//! The STREAM construction of Hoang, Reyhanitabar, Rogaway and Vizár, "Online Authenticated-Encryption and its
//! Nonce-Reuse Misuse-Resistance" (CRYPTO 2015, §7), over XChaCha20-Poly1305 – kernoid's own, written from the paper.
//!
//! **Part of the external audit before 1.0.** Change it only with review, and with tests of what it refuses; content
//! already stored must keep opening (`crypto::tests::stored_content_keeps_opening_and_seals_the_same`).
//!
//! In the paper's notation: a message M is cut into segments M₀ ‖ M₁ ‖ … ‖ M_{m−1}. With key K, nonce N and associated
//! data A, segment i is encrypted by the underlying AEAD E as
//!
//! ```text
//! C_i = E_K^{N_i, A}(M_i)    with    N_i = N ‖ [i]₃₂ ‖ [a_i]₈,    a_i = 1 if i = m − 1, else 0
//! ```
//!
//! – the segment's number as a 32-bit big-endian counter and one byte that marks the last segment, together the last
//! five bytes of E's 24-byte nonce; N is the remaining 19 bytes (this is the variant called `StreamBE32` elsewhere).
//! Every C_i carries its own tag, so a reader can release M_i before it has read the rest. Decryption D runs the same
//! nonces: a segment moved to another position, a segment repeated, a stream cut after any non-last segment, or one
//! extended past its last segment fails authentication of the segment where it happens.
//!
//! The counter never wraps: after segment 2³² − 1 there can be no further segment, so only a last one is accepted
//! there. `last` takes the stream by value: once the last segment is done, nothing follows.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};

use super::CryptoError;

/// Length of N, the nonce prefix: E's 24-byte nonce minus the 4-byte counter and the 1-byte last flag.
pub(super) const NONCE_PREFIX_LEN: usize = 19;

/// One direction of a stream: E_K with N, at segment i.
pub(super) struct Chunks {
    aead: XChaCha20Poly1305,
    prefix: [u8; NONCE_PREFIX_LEN],
    i: u32,
}

impl Chunks {
    /// A stream under key K (`aead`) and nonce N (`prefix`), at segment 0.
    pub(super) fn new(aead: XChaCha20Poly1305, prefix: [u8; NONCE_PREFIX_LEN]) -> Self {
        Self { aead, prefix, i: 0 }
    }

    /// N_i = N ‖ [i]₃₂ ‖ [a]₈.
    fn nonce(&self, last: bool) -> XNonce {
        let mut nonce = XNonce::default();
        let (prefix, rest) = nonce.split_at_mut(NONCE_PREFIX_LEN);
        prefix.copy_from_slice(&self.prefix);
        rest[..4].copy_from_slice(&self.i.to_be_bytes());
        rest[4] = u8::from(last);
        nonce
    }

    /// i + 1 for a segment that is not the last; there is none after 2³² − 1.
    fn next(&self) -> Result<u32, CryptoError> {
        self.i.checked_add(1).ok_or(CryptoError::Format)
    }

    /// C_i = E_K^{N_i, A}(M_i) for a segment that is not the last (a_i = 0).
    pub(super) fn seal_next(&mut self, aad: &[u8], segment: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let next = self.next()?;
        let sealed = self.seal(false, aad, segment)?;
        self.i = next;
        Ok(sealed)
    }

    /// C_{m−1} = E_K^{N_{m−1}, A}(M_{m−1}) for the last segment (a = 1); the stream ends.
    pub(super) fn seal_last(self, aad: &[u8], segment: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.seal(true, aad, segment)
    }

    /// M_i = D_K^{N_i, A}(C_i) for a segment that is not the last; fails if C_i was made for another i or as last.
    pub(super) fn open_next(&mut self, aad: &[u8], segment: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let next = self.next()?;
        let opened = self.open(false, aad, segment)?;
        self.i = next;
        Ok(opened)
    }

    /// M_{m−1} = D_K^{N_{m−1}, A}(C_{m−1}); fails unless C was made as the last segment at this i.
    pub(super) fn open_last(self, aad: &[u8], segment: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.open(true, aad, segment)
    }

    fn seal(&self, last: bool, aad: &[u8], segment: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.aead.encrypt(&self.nonce(last), Payload { msg: segment, aad }).map_err(|_| CryptoError::Authentication)
    }

    fn open(&self, last: bool, aad: &[u8], segment: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.aead.decrypt(&self.nonce(last), Payload { msg: segment, aad }).map_err(|_| CryptoError::Authentication)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::KeyInit;

    const PREFIX: [u8; NONCE_PREFIX_LEN] = [7; NONCE_PREFIX_LEN];

    fn aead() -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&[1; 32].into())
    }

    fn at(i: u32) -> Chunks {
        Chunks { i, ..Chunks::new(aead(), PREFIX) }
    }

    #[test]
    fn segments_are_the_aead_under_the_paper_nonce() {
        // N_i = N ‖ [i]₃₂ ‖ [a]₈, built by hand and given to E directly.
        let by_hand = |i: u32, a: u8| {
            let nonce: Vec<u8> = [&PREFIX[..], &i.to_be_bytes(), &[a]].concat();
            let nonce = <&XNonce>::try_from(nonce.as_slice()).unwrap();
            aead().encrypt(nonce, Payload { msg: b"segment", aad: b"A" }).unwrap()
        };
        let mut stream = Chunks::new(aead(), PREFIX);
        assert_eq!(stream.seal_next(b"A", b"segment").unwrap(), by_hand(0, 0));
        assert_eq!(stream.seal_next(b"A", b"segment").unwrap(), by_hand(1, 0));
        assert_eq!(stream.seal_last(b"A", b"segment").unwrap(), by_hand(2, 1));
        assert_eq!(at(0x0102_0304).seal_last(b"A", b"segment").unwrap(), by_hand(0x0102_0304, 1));
    }

    #[test]
    fn the_last_flag_cannot_be_swapped() {
        let next = Chunks::new(aead(), PREFIX).seal_next(b"A", b"m").unwrap();
        let last = Chunks::new(aead(), PREFIX).seal_last(b"A", b"m").unwrap();
        // A non-last segment read as the last one (the stream cut after it), and a last one read as non-last.
        assert_eq!(Chunks::new(aead(), PREFIX).open_last(b"A", &next), Err(CryptoError::Authentication));
        assert_eq!(Chunks::new(aead(), PREFIX).open_next(b"A", &last), Err(CryptoError::Authentication));
        assert_eq!(Chunks::new(aead(), PREFIX).open_next(b"A", &next).unwrap(), b"m");
        assert_eq!(Chunks::new(aead(), PREFIX).open_last(b"A", &last).unwrap(), b"m");
    }

    #[test]
    fn a_failed_segment_does_not_advance_the_stream() {
        let mut writer = Chunks::new(aead(), PREFIX);
        let first = writer.seal_next(b"A", b"0").unwrap();
        let mut reader = Chunks::new(aead(), PREFIX);
        assert!(reader.open_next(b"B", &first).is_err());
        assert_eq!(reader.open_next(b"A", &first).unwrap(), b"0");
    }

    #[test]
    fn the_counter_does_not_wrap() {
        // At i = 2³² − 1 only the last segment fits, in both directions.
        assert_eq!(at(u32::MAX).seal_next(b"A", b"m"), Err(CryptoError::Format));
        let last = at(u32::MAX).seal_last(b"A", b"m").unwrap();
        assert_eq!(at(u32::MAX).open_next(b"A", &last), Err(CryptoError::Format));
        assert_eq!(at(u32::MAX).open_last(b"A", &last).unwrap(), b"m");
        // Segment 2³² − 2 still has a successor; the stream then stands at 2³² − 1.
        let mut stream = at(u32::MAX - 1);
        stream.seal_next(b"A", b"m").unwrap();
        assert_eq!(stream.i, u32::MAX);
        assert_eq!(stream.seal_next(b"A", b"m"), Err(CryptoError::Format));
        // A wrapped counter would reuse N_0: segment 0 does not open at the end of the counter.
        let zero = Chunks::new(aead(), PREFIX).seal_next(b"A", b"m").unwrap();
        assert!(at(u32::MAX).open_last(b"A", &zero).is_err());
    }
}
