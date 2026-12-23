//! Decryption of GnuPG 2.4's "OCB encrypted data" packets (packet tag 20).
//!
//! GnuPG 2.3+ (and so current Kleopatra / Gpg4win) encrypts with this
//! LibrePGP-only packet whenever every recipient key advertises support for
//! it, which all keys made by GnuPG 2.4 do. It is not part of the OpenPGP
//! standard (RFC 9580), so Sequoia doesn't read it; we decrypt it here
//! and hand the inner message back to Sequoia.
//!
//! Format (draft-koch-librepgp, "OCB Encrypted Data Packet"):
//!   version(1)=1 | cipher(1) | aead(1)=2 (OCB) | chunk-size(1) | IV(15)
//!   then chunks of ciphertext, each followed by a 16-byte tag, then a
//!   final 16-byte tag.
//!   nonce_i  = IV with its last 8 bytes XORed with big-endian i
//!   aad_i    = 0xD4 | version | cipher | aead | chunk-size | be64(i)
//!   aad_last = 0xD4 | version | cipher | aead | chunk-size | be64(n) | be64(total)

use anyhow::{anyhow, bail, Result};
use ocb3::aead::array::Array;
use ocb3::aead::consts::U15;
use ocb3::{AeadInOut, KeyInit, Ocb3};

const TAG_LEN: usize = 16;
const IV_LEN: usize = 15;

/// Parsed header of an OCB encrypted data packet body.
pub struct OcbHeader {
    pub cipher: u8,
    pub chunk_size: usize,
    header: [u8; 4],
    iv: [u8; IV_LEN],
}

pub fn parse_header(body: &[u8]) -> Result<(OcbHeader, &[u8])> {
    if body.len() < 4 + IV_LEN + TAG_LEN {
        bail!("Truncated encrypted data");
    }
    let (version, cipher, aead, c) = (body[0], body[1], body[2], body[3]);
    if version != 1 {
        bail!("Unsupported OCB packet version {version}");
    }
    if aead != 2 {
        bail!("Unsupported AEAD mode {aead} (only OCB is supported)");
    }
    if c > 56 {
        bail!("Invalid chunk size");
    }
    let mut iv = [0u8; IV_LEN];
    iv.copy_from_slice(&body[4..4 + IV_LEN]);
    Ok((
        OcbHeader {
            cipher,
            chunk_size: 1usize << (c as u32 + 6),
            header: [version, cipher, aead, c],
            iv,
        },
        &body[4 + IV_LEN..],
    ))
}

fn nonce(iv: &[u8; IV_LEN], index: u64) -> [u8; IV_LEN] {
    let mut n = *iv;
    for (b, x) in n[IV_LEN - 8..].iter_mut().zip(index.to_be_bytes()) {
        *b ^= x;
    }
    n
}

fn aad(h: &OcbHeader, index: u64, total: Option<u64>) -> Vec<u8> {
    let mut a = Vec::with_capacity(21);
    a.push(0xC0 | 20); // new-format packet tag 20
    a.extend_from_slice(&h.header);
    a.extend_from_slice(&index.to_be_bytes());
    if let Some(t) = total {
        a.extend_from_slice(&t.to_be_bytes());
    }
    a
}

macro_rules! open_with {
    ($aes:ty, $key:expr, $h:expr, $data:expr) => {{
        let cipher = Ocb3::<$aes, U15>::new_from_slice($key)
            .map_err(|_| anyhow!("Session key has the wrong length"))?;
        let open = |idx: u64, total: Option<u64>, buf: &mut [u8], tag: &[u8]| -> Result<()> {
            let n = nonce(&$h.iv, idx);
            let nonce = Array::try_from(&n[..]).expect("15-byte nonce");
            let tag = Array::try_from(tag).map_err(|_| anyhow!("bad tag"))?;
            cipher
                .decrypt_inout_detached(&nonce, &aad(&$h, idx, total), buf.into(), &tag)
                .map_err(|_| anyhow!("The file is damaged or was tampered with (authentication failed)"))
        };
        decrypt_chunks($h, $data, open)
    }};
}

fn decrypt_chunks(
    h: &OcbHeader,
    data: &[u8],
    open: impl Fn(u64, Option<u64>, &mut [u8], &[u8]) -> Result<()>,
) -> Result<Vec<u8>> {
    if data.len() < TAG_LEN {
        bail!("Truncated encrypted data");
    }
    let (chunks, final_tag) = data.split_at(data.len() - TAG_LEN);
    let mut out = Vec::with_capacity(chunks.len());
    let mut index = 0u64;
    let mut rest = chunks;
    while !rest.is_empty() {
        let take = (h.chunk_size + TAG_LEN).min(rest.len());
        if take <= TAG_LEN {
            bail!("Truncated encrypted data");
        }
        let (chunk, tail) = rest.split_at(take);
        let (ct, tag) = chunk.split_at(take - TAG_LEN);
        let mut buf = ct.to_vec();
        open(index, None, &mut buf, tag)?;
        out.extend_from_slice(&buf);
        index += 1;
        rest = tail;
    }
    open(index, Some(out.len() as u64), &mut [], final_tag)?;
    Ok(out)
}

/// Decrypt an OCB packet body with `key`, returning the inner OpenPGP
/// message (usually compressed and/or literal data packets).
pub fn decrypt_body(body: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    let (h, data) = parse_header(body)?;
    match h.cipher {
        7 => open_with!(aes::Aes128, key, &h, data),
        8 => open_with!(aes::Aes192, key, &h, data),
        9 => open_with!(aes::Aes256, key, &h, data),
        other => bail!("Unsupported cipher {other} in OCB packet"),
    }
}
