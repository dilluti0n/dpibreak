// SPDX-FileCopyrightText: 2026 Dilluti0n <hskimse1@gmail.com>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Verify the detached OpenPGP signature of a release, as made by
//! `gpg --detach-sign`.
//!
//! Only a v4 signature of a binary document by an ECDSA P-384 key over
//! SHA-384 (RFC 4880) is supported.

use anyhow::{Result, anyhow, bail, ensure};
use windows::Win32::Foundation::{NTSTATUS, STATUS_SUCCESS};
use windows::Win32::Security::Cryptography::{
    BCRYPT_ALG_HANDLE, BCRYPT_ECCKEY_BLOB, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P384_ALGORITHM,
    BCRYPT_ECDSA_PUBLIC_P384_MAGIC, BCRYPT_FLAGS, BCRYPT_HASH_HANDLE, BCRYPT_HASH_LENGTH,
    BCRYPT_KEY_HANDLE, BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS, BCRYPT_SHA256_ALGORITHM,
    BCRYPT_SHA384_ALGORITHM, BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash,
    BCryptDestroyKey, BCryptFinishHash, BCryptGetProperty, BCryptHashData, BCryptImportKeyPair,
    BCryptOpenAlgorithmProvider, BCryptVerifySignature,
};
use windows::core::PCWSTR;

/// Public point (0x04 || X || Y) of the release signing subkey
/// D94F 9BFF 6727 4BCE 956B  9842 8B37 689A EB8B 1DB2, a subkey of
/// 3D46 86CA C75A 49A6 9E49  6920 99A8 DC6D A49A B13C.
const SIGNING_KEY: [u8; 97] = [
    0x04, 0xe7, 0xa4, 0xcc, 0x10, 0x0b, 0xfa, 0x22, 0x32, 0xd3, 0xe5, 0x73, 0x06, 0xfb, 0x3d, 0x12,
    0x51, 0x7a, 0x2f, 0x7c, 0x8c, 0x3e, 0x48, 0xef, 0x52, 0x97, 0xb2, 0xd7, 0xbb, 0xd1, 0x42, 0xbc,
    0x5d, 0x9a, 0xea, 0x19, 0x5c, 0xfe, 0xfe, 0x45, 0x0d, 0xd2, 0xca, 0xa4, 0xe8, 0x9c, 0xfc, 0xef,
    0xd1, 0x25, 0x75, 0x25, 0xb4, 0xf2, 0x0a, 0xbf, 0x71, 0x69, 0xaa, 0x07, 0x39, 0x2c, 0xe8, 0x9b,
    0x6c, 0x8a, 0x7a, 0xd1, 0xdf, 0x02, 0x4e, 0x8f, 0xe5, 0x1f, 0xf8, 0x5b, 0xd6, 0x35, 0xd6, 0x89,
    0xc2, 0xbd, 0xb5, 0x80, 0xdf, 0x13, 0xe6, 0x97, 0x2a, 0xd1, 0xb3, 0x5d, 0x76, 0x80, 0x00, 0xce,
    0x02,
];

/// Size of a P-384 coordinate, and of r and s.
const P384_LEN: usize = 48;

const TAG_SIGNATURE: u8 = 2;
const SIG_BINARY: u8 = 0x00;
const PK_ECDSA: u8 = 19;
const HASH_SHA384: u8 = 9;
const SUBPACKET_CREATION_TIME: u8 = 2;

/// Verify `sig`, a binary detached signature, of `data`. A signature
/// file with several signatures, as made while moving to a new key, is
/// good if any of them is.
pub fn verify(data: &[u8], sig: &[u8]) -> Result<()> {
    let mut next = sig;
    let mut last_err = anyhow!("gpg: no signature");

    while !next.is_empty() {
        let Decoded {
            value: packet,
            next: rest,
        } = Packet::decode(next)?;
        next = rest;
        if packet.tag != TAG_SIGNATURE {
            continue;
        }
        match verify_one(data, packet.body) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }

    Err(last_err)
}

fn verify_one(data: &[u8], body: &[u8]) -> Result<()> {
    let Decoded { value: sig, next } = Signature::decode(body)?;
    ensure!(next.is_empty(), "gpg: trailing data in signature");

    let rs = [sig.r.to_p384()?, sig.s.to_p384()?].concat();

    let trailer_len = (sig.hashed.len() as u32).to_be_bytes();
    let digest = hash(
        BCRYPT_SHA384_ALGORITHM,
        &[data, sig.hashed, &[0x04, 0xff], &trailer_len],
    )?;
    ensure!(digest[..2] == sig.left16, "gpg: bad signature");

    ecdsa_p384_verify(&digest, &rs)
}

/// An OpenPGP packet (RFC 4880 4.2)
struct Packet<'a> {
    tag: u8,
    body: &'a [u8],
}

impl<'a> Decode<'a> for Packet<'a> {
    fn decode(bytes: &'a [u8]) -> Result<Decoded<'a, Self>> {
        let Decoded { value: ctb, next } = u8::decode(bytes)?;
        ensure!(ctb & 0x80 != 0, "gpg: not a packet");

        let (tag, Decoded { value: len, next }) = if ctb & 0x40 != 0 {
            let Decoded { value: first, next } = u8::decode(next)?;
            let len = match first {
                0..192 => Decoded {
                    value: first as usize,
                    next,
                },
                192..224 => two_octet_length(first, next)?,
                255 => u32::decode(next)?.map(|n| n as usize),
                _ => bail!("gpg: partial body length is not supported"),
            };
            (ctb & 0x3f, len)
        } else {
            let len = match ctb & 3 {
                0 => u8::decode(next)?.map(usize::from),
                1 => u16::decode(next)?.map(usize::from),
                2 => u32::decode(next)?.map(|n| n as usize),
                _ => bail!("gpg: indeterminate length is not supported"),
            };
            ((ctb >> 2) & 0xf, len)
        };

        let Decoded { value: body, next } = take(next, len)?;
        Ok(Decoded {
            value: Self { tag, body },
            next,
        })
    }
}

/// A v4 signature packet body (RFC 4880 5.2.3) of a binary document by
/// an ECDSA key over SHA-384
struct Signature<'a> {
    /// The signature up to the hashed subpackets, which the hash covers
    hashed: &'a [u8],
    /// The first two bytes of the hash
    left16: [u8; 2],
    r: Mpi<'a>,
    s: Mpi<'a>,
}

impl<'a> Decode<'a> for Signature<'a> {
    fn decode(bytes: &'a [u8]) -> Result<Decoded<'a, Self>> {
        let Decoded {
            value: [version, sig_type, pk_algo, hash_algo],
            next,
        } = <[u8; 4]>::decode(bytes)?;
        ensure!(version == 4, "gpg: not a v4 signature");
        ensure!(
            sig_type == SIG_BINARY,
            "gpg: not a signature of a binary document"
        );
        ensure!(pk_algo == PK_ECDSA, "gpg: not an ECDSA signature");
        ensure!(hash_algo == HASH_SHA384, "gpg: not a SHA-384 signature");

        let Decoded {
            value: hashed_len,
            next,
        } = u16::decode(next)?;
        let Decoded {
            value: mut subpackets,
            next,
        } = take(next, hashed_len.into())?;
        // Reject a critical subpacket that this does not know, as
        // RFC 4880 5.2.3.1 says.
        while !subpackets.is_empty() {
            let Decoded { value: sub, next } = Subpacket::decode(subpackets)?;
            if sub.critical && sub.ty != SUBPACKET_CREATION_TIME {
                bail!("gpg: unknown critical subpacket {}", sub.ty);
            }
            subpackets = next;
        }
        let hashed = &bytes[..bytes.len() - next.len()];

        let Decoded {
            value: unhashed_len,
            next,
        } = u16::decode(next)?;
        let Decoded { next, .. } = take(next, unhashed_len.into())?;
        let Decoded {
            value: left16,
            next,
        } = <[u8; 2]>::decode(next)?;
        let Decoded { value: r, next } = Mpi::decode(next)?;
        let Decoded { value: s, next } = Mpi::decode(next)?;

        Ok(Decoded {
            value: Self {
                hashed,
                left16,
                r,
                s,
            },
            next,
        })
    }
}

/// A signature subpacket (RFC 4880 5.2.3.1)
struct Subpacket {
    critical: bool,
    ty: u8,
}

impl<'a> Decode<'a> for Subpacket {
    fn decode(bytes: &'a [u8]) -> Result<Decoded<'a, Self>> {
        let Decoded { value: first, next } = u8::decode(bytes)?;
        let Decoded { value: len, next } = match first {
            0..192 => Decoded {
                value: first as usize,
                next,
            },
            192..255 => two_octet_length(first, next)?,
            255 => u32::decode(next)?.map(|n| n as usize),
        };
        let Decoded { value: body, next } = take(next, len)?;
        let Decoded { value: ty, .. } = u8::decode(body)?;
        Ok(Decoded {
            value: Self {
                critical: ty & 0x80 != 0,
                ty: ty & 0x7f,
            },
            next,
        })
    }
}

/// A multiprecision integer (RFC 4880 3.2), big-endian
struct Mpi<'a>(&'a [u8]);

impl Mpi<'_> {
    /// The value left-padded with zeros to the size of a P-384 scalar
    fn to_p384(&self) -> Result<[u8; P384_LEN]> {
        let mut out = [0; P384_LEN];
        let n = self.0;
        ensure!(n.len() <= P384_LEN, "gpg: ECDSA value too long");
        out[P384_LEN - n.len()..].copy_from_slice(n);
        Ok(out)
    }
}

impl<'a> Decode<'a> for Mpi<'a> {
    fn decode(bytes: &'a [u8]) -> Result<Decoded<'a, Self>> {
        let Decoded { value: bits, next } = u16::decode(bytes)?;
        take(next, usize::from(bits).div_ceil(8)).map(|d| d.map(Self))
    }
}

/// A two-octet body length (RFC 4880 4.2.2.2), of which `first` was read
fn two_octet_length(first: u8, bytes: &[u8]) -> Result<Decoded<'_, usize>> {
    let Decoded {
        value: second,
        next,
    } = u8::decode(bytes)?;
    Ok(Decoded {
        value: ((usize::from(first) - 192) << 8) + usize::from(second) + 192,
        next,
    })
}

/// The first `n` bytes of `bytes`
fn take(bytes: &[u8], n: usize) -> Result<Decoded<'_, &[u8]>> {
    match bytes.split_at_checked(n) {
        Some((value, next)) => Ok(Decoded { value, next }),
        None => bail!("gpg: truncated signature"),
    }
}

/// A type that can be decoded from the start of OpenPGP data
trait Decode<'a>: Sized {
    fn decode(bytes: &'a [u8]) -> Result<Decoded<'a, Self>>;
}

/// A decoded value together with the remaining input
struct Decoded<'a, T> {
    value: T,
    next: &'a [u8],
}

impl<'a, T> Decoded<'a, T> {
    fn map<U>(self, f: impl FnOnce(T) -> U) -> Decoded<'a, U> {
        Decoded {
            value: f(self.value),
            next: self.next,
        }
    }
}

impl<'a, const N: usize> Decode<'a> for [u8; N] {
    fn decode(bytes: &'a [u8]) -> Result<Decoded<'a, Self>> {
        match bytes.split_first_chunk::<N>() {
            Some((&value, next)) => Ok(Decoded { value, next }),
            None => bail!("gpg: truncated signature"),
        }
    }
}

impl Decode<'_> for u8 {
    fn decode(bytes: &[u8]) -> Result<Decoded<'_, Self>> {
        Ok(<[u8; 1]>::decode(bytes)?.map(|[b]| b))
    }
}

impl Decode<'_> for u16 {
    fn decode(bytes: &[u8]) -> Result<Decoded<'_, Self>> {
        Ok(<[u8; 2]>::decode(bytes)?.map(Self::from_be_bytes))
    }
}

impl Decode<'_> for u32 {
    fn decode(bytes: &[u8]) -> Result<Decoded<'_, Self>> {
        Ok(<[u8; 4]>::decode(bytes)?.map(Self::from_be_bytes))
    }
}

fn check(status: NTSTATUS, what: &str) -> Result<()> {
    if status == STATUS_SUCCESS {
        Ok(())
    } else {
        bail!("{what} failed: NTSTATUS {:#010x}", status.0)
    }
}

struct Alg(BCRYPT_ALG_HANDLE);

impl Alg {
    fn open(id: PCWSTR) -> Result<Self> {
        let mut h = BCRYPT_ALG_HANDLE::default();
        check(
            unsafe {
                BCryptOpenAlgorithmProvider(
                    &mut h,
                    id,
                    None,
                    BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
                )
            },
            "BCryptOpenAlgorithmProvider",
        )?;
        Ok(Self(h))
    }
}

impl Drop for Alg {
    fn drop(&mut self) {
        unsafe {
            _ = BCryptCloseAlgorithmProvider(self.0, 0);
        }
    }
}

/// Hash the concatenation of `parts` with algorithm `id`.
fn hash(id: PCWSTR, parts: &[&[u8]]) -> Result<Vec<u8>> {
    let alg = Alg::open(id)?;

    let mut len = [0u8; 4];
    let mut got = 0;
    check(
        unsafe {
            BCryptGetProperty(
                alg.0.into(),
                BCRYPT_HASH_LENGTH,
                Some(&mut len),
                &mut got,
                0,
            )
        },
        "BCryptGetProperty",
    )?;
    let mut out = vec![0u8; u32::from_ne_bytes(len) as usize];

    let mut h = BCRYPT_HASH_HANDLE::default();
    check(
        unsafe { BCryptCreateHash(alg.0, &mut h, None, None, 0) },
        "BCryptCreateHash",
    )?;
    let result = (|| {
        for part in parts {
            check(unsafe { BCryptHashData(h, part, 0) }, "BCryptHashData")?;
        }
        check(
            unsafe { BCryptFinishHash(h, &mut out, 0) },
            "BCryptFinishHash",
        )
    })();
    unsafe {
        _ = BCryptDestroyHash(h);
    }
    result?;

    Ok(out)
}

pub fn sha256(data: &[u8]) -> Result<Vec<u8>> {
    hash(BCRYPT_SHA256_ALGORITHM, &[data])
}

/// Verify `rs` (r || s) of `digest` against [`SIGNING_KEY`].
fn ecdsa_p384_verify(digest: &[u8], rs: &[u8]) -> Result<()> {
    let alg = Alg::open(BCRYPT_ECDSA_P384_ALGORITHM)?;

    let header = BCRYPT_ECCKEY_BLOB {
        dwMagic: BCRYPT_ECDSA_PUBLIC_P384_MAGIC,
        cbKey: P384_LEN as u32,
    };
    let mut blob = Vec::with_capacity(8 + 2 * P384_LEN);
    blob.extend(header.dwMagic.to_le_bytes());
    blob.extend(header.cbKey.to_le_bytes());
    blob.extend(&SIGNING_KEY[1..]);

    let mut key = BCRYPT_KEY_HANDLE::default();
    check(
        unsafe { BCryptImportKeyPair(alg.0, None, BCRYPT_ECCPUBLIC_BLOB, &mut key, &blob, 0) },
        "BCryptImportKeyPair",
    )?;
    let status = unsafe { BCryptVerifySignature(key, None, digest, rs, BCRYPT_FLAGS(0)) };
    unsafe {
        _ = BCryptDestroyKey(key);
    }

    ensure!(status == STATUS_SUCCESS, "gpg: bad signature");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// sha256sum.txt of v0.6.2. build.ps1 ends its line with CRLF.
    const LIST: &[u8] = b"\
        606a2b4179b423ab9d4b0f0210dedbb3fc9e7c09af52949164893bd53a7dda6f \
        *dpibreak-0.6.2-x86_64-pc-windows-msvc.zip\r\n\
        bb19b1f9716efa15b801c2ad53f787412b44d59123b81b740f569eda2abd3f9a  \
        dpibreak-0.6.2-x86_64-unknown-linux-musl.tar.gz\n";

    /// sha256sum.txt.sig of v0.6.2.
    const SIG: &[u8] = &[
        0x88, 0xc6, 0x04, 0x00, 0x13, 0x09, 0x00, 0x4e, 0x16, 0x21, 0x04, 0xd9, 0x4f, 0x9b, 0xff,
        0x67, 0x27, 0x4b, 0xce, 0x95, 0x6b, 0x98, 0x42, 0x8b, 0x37, 0x68, 0x9a, 0xeb, 0x8b, 0x1d,
        0xb2, 0x05, 0x02, 0x6a, 0x56, 0x91, 0xfd, 0x1b, 0x14, 0x80, 0x00, 0x00, 0x00, 0x00, 0x04,
        0x00, 0x0e, 0x6d, 0x61, 0x6e, 0x75, 0x32, 0x2c, 0x32, 0x2e, 0x35, 0x2b, 0x31, 0x2e, 0x31,
        0x32, 0x2c, 0x32, 0x2c, 0x32, 0x14, 0x1c, 0x68, 0x73, 0x6b, 0x69, 0x6d, 0x40, 0x64, 0x69,
        0x6c, 0x6c, 0x75, 0x74, 0x69, 0x30, 0x6e, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x0a, 0x09, 0x10,
        0x8b, 0x37, 0x68, 0x9a, 0xeb, 0x8b, 0x1d, 0xb2, 0x7e, 0x0a, 0x01, 0x80, 0xd1, 0x98, 0xeb,
        0x5c, 0x21, 0x00, 0x27, 0xb6, 0xd4, 0x78, 0x56, 0x04, 0xb8, 0x68, 0x95, 0xc6, 0x20, 0x48,
        0x62, 0x5e, 0x74, 0x6b, 0x20, 0x48, 0x4f, 0x20, 0x60, 0x73, 0xf5, 0x19, 0xcb, 0x08, 0x0b,
        0x40, 0x0e, 0xbb, 0x93, 0x71, 0x1a, 0x9d, 0xb4, 0x5b, 0x1c, 0xbc, 0x69, 0x64, 0xf1, 0xf5,
        0x01, 0x7f, 0x7b, 0xcf, 0x63, 0x4f, 0x2a, 0xd3, 0x98, 0x53, 0xd8, 0x5d, 0x25, 0x46, 0x47,
        0xca, 0x23, 0x8d, 0xad, 0x53, 0xca, 0x66, 0x5c, 0x8e, 0xd1, 0xfe, 0x15, 0x56, 0xb3, 0x4f,
        0xa8, 0x69, 0xc4, 0x75, 0x96, 0x0a, 0xd7, 0x32, 0x28, 0x9c, 0x2d, 0xc0, 0x3f, 0xf7, 0xea,
        0xa8, 0x16, 0x4b, 0x03, 0x85,
    ];

    #[test]
    fn good() {
        verify(LIST, SIG).unwrap();
    }

    #[test]
    fn tampered_data() {
        let mut list = LIST.to_vec();
        list[0] ^= 1;
        assert!(verify(&list, SIG).is_err());
    }

    #[test]
    fn tampered_signature() {
        let mut sig = SIG.to_vec();
        let last = sig.len() - 1;
        sig[last] ^= 1;
        assert!(verify(LIST, &sig).is_err());
    }

    #[test]
    fn truncated_signature() {
        for n in 0..SIG.len() {
            assert!(verify(LIST, &SIG[..n]).is_err(), "{n}");
        }
    }

    #[test]
    fn any_of_several() {
        let mut bad = SIG.to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        verify(LIST, &[&bad[..], SIG].concat()).unwrap();
        assert!(verify(LIST, &[&bad[..], &bad[..]].concat()).is_err());
    }

    #[test]
    fn sha256_known() {
        let got = sha256(b"abc").unwrap();
        assert_eq!(
            got[..4],
            [0xba, 0x78, 0x16, 0xbf],
            "SHA-256(\"abc\") starts with ba7816bf"
        );
    }
}
