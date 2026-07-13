//! ssh-agent wire protocol (draft-miller-ssh-agent) and SSH encodings
//! for ecdsa-sha2-nistp256 (RFC 5656), hand-rolled so every byte is auditable.

use std::io::{self, Read, Write};

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENTC_EXTENSION: u8 = 27;

pub const KEY_TYPE: &str = "ecdsa-sha2-nistp256";
pub const CURVE_NAME: &str = "nistp256";

/// Upper bound on a single agent message; sign requests for interactive
/// auth are well under this even with large certificates in play.
const MAX_MSG: usize = 256 * 1024;

/// Read one length-prefixed agent message. Returns None on clean EOF.
pub fn read_message<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_MSG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad message length {len}"),
        ));
    }
    let mut msg = vec![0u8; len];
    r.read_exact(&mut msg)?;
    Ok(Some(msg))
}

pub fn write_message<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    w.write_all(&(payload.len() as u32).to_be_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

pub fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

pub fn put_string(buf: &mut Vec<u8>, s: &[u8]) {
    put_u32(buf, s.len() as u32);
    buf.extend_from_slice(s);
}

/// Cursor over a received message for strict parsing.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub fn take_u32(&mut self) -> Result<u32, String> {
        if self.buf.len() - self.pos < 4 {
            return Err("truncated u32".into());
        }
        let v = u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    pub fn take_string(&mut self) -> Result<&'a [u8], String> {
        let len = self.take_u32()? as usize;
        if self.buf.len() - self.pos < len {
            return Err("truncated string".into());
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    pub fn expect_done(&self) -> Result<(), String> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err("trailing bytes in message".into())
        }
    }
}

pub struct SignRequest<'a> {
    pub key_blob: &'a [u8],
    pub data: &'a [u8],
    #[allow(dead_code)] // flags only affect RSA; kept for completeness
    pub flags: u32,
}

/// Parse the payload of SSH_AGENTC_SIGN_REQUEST (after the type byte).
pub fn parse_sign_request(payload: &[u8]) -> Result<SignRequest<'_>, String> {
    let mut r = Reader::new(payload);
    let key_blob = r.take_string()?;
    let data = r.take_string()?;
    let flags = r.take_u32()?;
    r.expect_done()?;
    Ok(SignRequest {
        key_blob,
        data,
        flags,
    })
}

/// SSH public key blob for a P-256 point (RFC 5656 section 3.1):
/// string "ecdsa-sha2-nistp256", string "nistp256",
/// string 0x04 || x (32 bytes) || y (32 bytes).
pub fn pubkey_blob(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    point.extend_from_slice(x);
    point.extend_from_slice(y);

    let mut blob = Vec::new();
    put_string(&mut blob, KEY_TYPE.as_bytes());
    put_string(&mut blob, CURVE_NAME.as_bytes());
    put_string(&mut blob, &point);
    blob
}

/// One line suitable for authorized_keys.
pub fn authorized_key_line(blob: &[u8], comment: &str) -> String {
    format!("{} {} {}", KEY_TYPE, base64_encode(blob), comment)
}

/// SSH signature blob (RFC 5656 section 3.1.2) from an ASN.1 DER
/// ECDSA signature as produced by Android Keystore:
/// string "ecdsa-sha2-nistp256", string (mpint r || mpint s).
pub fn signature_blob(der: &[u8]) -> Result<Vec<u8>, String> {
    let (r, s) = parse_ecdsa_der(der)?;
    let mut inner = Vec::new();
    put_string(&mut inner, &mpint(&r));
    put_string(&mut inner, &mpint(&s));

    let mut sig = Vec::new();
    put_string(&mut sig, KEY_TYPE.as_bytes());
    put_string(&mut sig, &inner);
    Ok(sig)
}

/// Strictly parse SEQUENCE { INTEGER r, INTEGER s }. A P-256 signature is
/// at most 72 bytes, so only short-form DER lengths are legal here.
fn parse_ecdsa_der(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    if der.len() < 8 || der[0] != 0x30 {
        return Err("not a DER SEQUENCE".into());
    }
    let seq_len = der[1] as usize;
    if der[1] >= 0x80 || seq_len != der.len() - 2 {
        return Err("bad DER SEQUENCE length".into());
    }
    let body = &der[2..];
    let (r, rest) = parse_der_integer(body)?;
    let (s, rest) = parse_der_integer(rest)?;
    if !rest.is_empty() {
        return Err("trailing bytes after DER integers".into());
    }
    Ok((r, s))
}

/// Parse one DER INTEGER, returning its unsigned magnitude (any single
/// sign-padding 0x00 stripped) and the remaining input.
fn parse_der_integer(input: &[u8]) -> Result<(Vec<u8>, &[u8]), String> {
    if input.len() < 3 || input[0] != 0x02 {
        return Err("not a DER INTEGER".into());
    }
    let len = input[1] as usize;
    if input[1] >= 0x80 || len == 0 || input.len() - 2 < len {
        return Err("bad DER INTEGER length".into());
    }
    let bytes = &input[2..2 + len];
    if bytes[0] & 0x80 != 0 {
        return Err("negative DER INTEGER in signature".into());
    }
    if len > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        return Err("non-minimal DER INTEGER".into());
    }
    let magnitude = if len > 1 && bytes[0] == 0 {
        bytes[1..].to_vec()
    } else {
        bytes.to_vec()
    };
    if magnitude.len() > 32 {
        return Err("DER INTEGER too large for P-256".into());
    }
    Ok((magnitude, &input[2 + len..]))
}

/// RFC 4251 mpint: minimal big-endian two's complement of a non-negative
/// value; prepend 0x00 when the top bit is set.
fn mpint(magnitude: &[u8]) -> Vec<u8> {
    let stripped: &[u8] = {
        let mut m = magnitude;
        while !m.is_empty() && m[0] == 0 {
            m = &m[1..];
        }
        m
    };
    let mut out = Vec::with_capacity(stripped.len() + 1);
    if !stripped.is_empty() && stripped[0] & 0x80 != 0 {
        out.push(0);
    }
    out.extend_from_slice(stripped);
    out
}

/// Decode a hex coordinate as printed by Java's BigInteger.toString(16):
/// lowercase, unpadded, possibly odd length. Left-pad to 32 bytes.
pub fn hex_to_coord(hex: &str) -> Result<[u8; 32], String> {
    let padded = if hex.len() % 2 == 1 {
        format!("0{hex}")
    } else {
        hex.to_string()
    };
    let mut bytes = Vec::with_capacity(padded.len() / 2);
    let chars = padded.as_bytes();
    for pair in chars.chunks(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        bytes.push(hi << 4 | lo);
    }
    while bytes.len() > 32 && bytes[0] == 0 {
        bytes.remove(0);
    }
    if bytes.len() > 32 {
        return Err(format!("coordinate longer than 32 bytes: {hex}"));
    }
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    Ok(out)
}

fn hex_val(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("invalid hex character {:?}", c as char)),
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn mpint_rfc4251_vectors() {
        assert_eq!(mpint(&[]), Vec::<u8>::new());
        assert_eq!(mpint(&[0]), Vec::<u8>::new());
        assert_eq!(
            mpint(&[0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]),
            vec![0x09, 0xa3, 0x78, 0xf9, 0xb2, 0xe3, 0x32, 0xa7]
        );
        assert_eq!(mpint(&[0x80]), vec![0x00, 0x80]);
        assert_eq!(mpint(&[0x00, 0x00, 0x7f]), vec![0x7f]);
    }

    #[test]
    fn pubkey_blob_matches_ssh_keygen() {
        // Generated with: ssh-keygen -t ecdsa -b 256
        let x = hex_to_coord("c8ec31019385e13ed90331c906026f68f9f33898ccee059781d6987c08e2e4b2")
            .unwrap();
        let y = hex_to_coord("6289c1b970bf0790ac1d63474b7968bdcd9136a995e72e0499f5e5a5926aed2b")
            .unwrap();
        let line = authorized_key_line(&pubkey_blob(&x, &y), "test");
        assert_eq!(
            line,
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBMjsMQGTheE+2QMxyQYCb2j58ziYzO4Fl4HWmHwI4uSyYonBuXC/B5CsHWNHS3lovc2RNqmV5y4EmfXlpZJq7Ss= test"
        );
    }

    #[test]
    fn hex_coord_padding() {
        // Java BigInteger.toString(16) strips leading zeros and may be odd length.
        let c = hex_to_coord("abc").unwrap();
        assert_eq!(&c[..30], &[0u8; 30]);
        assert_eq!(&c[30..], &[0x0a, 0xbc]);
        assert!(hex_to_coord(&"ff".repeat(33)).is_err());
        assert!(hex_to_coord("0g").is_err());
    }

    fn der_int(mag: &[u8]) -> Vec<u8> {
        let mut v = vec![0x02];
        if mag[0] & 0x80 != 0 {
            v.push(mag.len() as u8 + 1);
            v.push(0x00);
        } else {
            v.push(mag.len() as u8);
        }
        v.extend_from_slice(mag);
        v
    }

    fn der_sig(r: &[u8], s: &[u8]) -> Vec<u8> {
        let (ri, si) = (der_int(r), der_int(s));
        let mut v = vec![0x30, (ri.len() + si.len()) as u8];
        v.extend_from_slice(&ri);
        v.extend_from_slice(&si);
        v
    }

    #[test]
    fn der_to_ssh_signature() {
        let r = [0x7fu8; 32]; // top bit clear
        let mut s = [0x11u8; 32];
        s[0] = 0x90; // top bit set: DER pads with 0x00, mpint must re-pad
        let blob = signature_blob(&der_sig(&r, &s)).unwrap();

        let mut rd = Reader::new(&blob);
        assert_eq!(rd.take_string().unwrap(), KEY_TYPE.as_bytes());
        let inner = rd.take_string().unwrap();
        rd.expect_done().unwrap();

        let mut ird = Reader::new(inner);
        assert_eq!(ird.take_string().unwrap(), &r[..]);
        let s_mp = ird.take_string().unwrap();
        assert_eq!(s_mp[0], 0x00);
        assert_eq!(&s_mp[1..], &s[..]);
        ird.expect_done().unwrap();
    }

    #[test]
    fn der_rejects_malformed() {
        assert!(signature_blob(&[]).is_err());
        assert!(signature_blob(&[0x31, 0x00]).is_err()); // wrong tag
        let mut sig = der_sig(&[0x7f; 32], &[0x11; 32]);
        sig.push(0x00); // trailing garbage
        assert!(signature_blob(&sig).is_err());
        let sig = der_sig(&[0x7f; 32], &[0x11; 32]);
        assert!(signature_blob(&sig[..sig.len() - 1]).is_err()); // truncated
        // negative integer (top bit set, no 0x00 pad)
        let mut neg = vec![0x30, 0x08, 0x02, 0x02, 0x80, 0x01, 0x02, 0x02, 0x01, 0x01];
        assert!(signature_blob(&neg).is_err());
        // non-minimal integer (0x00 pad where none is needed)
        neg = vec![0x30, 0x09, 0x02, 0x03, 0x00, 0x01, 0x02, 0x02, 0x02, 0x01, 0x01];
        assert!(signature_blob(&neg).is_err());
    }

    #[test]
    fn sign_request_roundtrip() {
        let mut payload = Vec::new();
        put_string(&mut payload, b"blob");
        put_string(&mut payload, b"data");
        put_u32(&mut payload, 0);
        let req = parse_sign_request(&payload).unwrap();
        assert_eq!(req.key_blob, b"blob");
        assert_eq!(req.data, b"data");
        assert_eq!(req.flags, 0);

        payload.push(0xff);
        assert!(parse_sign_request(&payload).is_err());
    }

    #[test]
    fn message_framing_roundtrip() {
        let mut buf = Vec::new();
        write_message(&mut buf, &[SSH_AGENTC_REQUEST_IDENTITIES]).unwrap();
        let mut cur = std::io::Cursor::new(buf);
        assert_eq!(
            read_message(&mut cur).unwrap().unwrap(),
            vec![SSH_AGENTC_REQUEST_IDENTITIES]
        );
        assert!(read_message(&mut cur).unwrap().is_none()); // clean EOF
    }
}
