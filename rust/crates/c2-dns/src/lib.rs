//! Minimal DNS wire codec for the TXT tunnel.
//!
//! Only what the channel needs: an A-less query for TXT, and a response
//! carrying TXT strings. Names look like
//! `s.<fid>.<seq>.<total>.<chunk>.<agent>.c2t` (agent → server) and
//! `p.<agent>.c2t` (agent polling).

use data_encoding::BASE32_NOPAD;

pub const RECORD_TXT: u16 = 16;
pub const CLASS_IN: u16 = 1;
pub const DEFAULT_SUFFIX: &str = "c2t";
/// 35 raw bytes → 56 base32 chars, safely under the 63-char label limit.
pub const MAX_CHUNK: usize = 35;

pub fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.') {
        let bytes = label.as_bytes();
        let take = bytes.len().min(63);
        out.push(take as u8);
        out.extend_from_slice(&bytes[..take]);
    }
    out.push(0);
    out
}

fn read_name(message: &[u8], offset: &mut usize) -> Option<String> {
    let mut labels = Vec::new();
    loop {
        let length = *message.get(*offset)? as usize;
        *offset += 1;
        if length == 0 {
            break;
        }
        if length & 0xC0 == 0xC0 {
            // Compression pointer: follow once, only for responses we send.
            let low = *message.get(*offset)? as usize;
            *offset += 1;
            let pointer = ((length & 0x3F) << 8) | low;
            let mut cursor = pointer;
            if let Some(rest) = read_name(message, &mut cursor) {
                labels.push(rest);
            }
            break;
        }
        let end = *offset + length;
        let label = message.get(*offset..end)?;
        labels.push(String::from_utf8_lossy(label).to_string());
        *offset = end;
    }
    Some(labels.join("."))
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    push_u16(&mut out, id);
    push_u16(&mut out, 0x0100); // recursion desired
    push_u16(&mut out, 1); // qdcount
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    out.extend_from_slice(&encode_name(name));
    push_u16(&mut out, RECORD_TXT);
    push_u16(&mut out, CLASS_IN);
    out
}

pub struct Query {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
}

pub fn parse_query(message: &[u8]) -> Option<Query> {
    if message.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let qdcount = u16::from_be_bytes([message[4], message[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut offset = 12;
    let name = read_name(message, &mut offset)?;
    let qtype = u16::from_be_bytes([*message.get(offset)?, *message.get(offset + 1)?]);
    Some(Query { id, name, qtype })
}

pub fn build_response(id: u16, name: &str, txt: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u16(&mut out, id);
    push_u16(&mut out, 0x8180); // response, recursion available
    push_u16(&mut out, 1);
    push_u16(&mut out, txt.len() as u16);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    out.extend_from_slice(&encode_name(name));
    push_u16(&mut out, RECORD_TXT);
    push_u16(&mut out, CLASS_IN);

    for value in txt {
        out.extend_from_slice(&[0xC0, 0x0C]); // pointer to the question name
        push_u16(&mut out, RECORD_TXT);
        push_u16(&mut out, CLASS_IN);
        push_u32(&mut out, 0);
        let bytes = value.as_bytes();
        let take = bytes.len().min(255);
        push_u16(&mut out, (take + 1) as u16);
        out.push(take as u8);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

pub fn parse_response(message: &[u8]) -> Option<(u16, Vec<String>)> {
    if message.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([message[0], message[1]]);
    let qdcount = u16::from_be_bytes([message[4], message[5]]) as usize;
    let ancount = u16::from_be_bytes([message[6], message[7]]) as usize;
    let mut offset = 12;
    for _ in 0..qdcount {
        read_name(message, &mut offset)?;
        offset += 4;
    }
    let mut texts = Vec::new();
    for _ in 0..ancount {
        read_name(message, &mut offset)?;
        let atype = u16::from_be_bytes([*message.get(offset)?, *message.get(offset + 1)?]);
        offset += 8; // type, class, ttl
        let rdlength =
            u16::from_be_bytes([*message.get(offset)?, *message.get(offset + 1)?]) as usize;
        offset += 2;
        let end = offset + rdlength;
        let rdata = message.get(offset..end)?;
        if atype == RECORD_TXT {
            let mut cursor = 0;
            while cursor < rdata.len() {
                let length = rdata[cursor] as usize;
                cursor += 1;
                let text = rdata.get(cursor..cursor + length)?;
                texts.push(String::from_utf8_lossy(text).to_string());
                cursor += length;
            }
        }
        offset = end;
    }
    Some((id, texts))
}

pub fn encode_chunk(bytes: &[u8]) -> String {
    BASE32_NOPAD.encode(bytes).to_ascii_lowercase()
}

pub fn decode_chunk(text: &str) -> Option<Vec<u8>> {
    BASE32_NOPAD
        .decode(text.to_ascii_uppercase().as_bytes())
        .ok()
}

pub fn sanitize_agent(agent: &str) -> String {
    agent
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

/// `label` is an opaque per-agent routing label, never the agent id.
pub fn send_name(
    frame_id: &str,
    seq: usize,
    total: usize,
    chunk: &[u8],
    label: &str,
    suffix: &str,
) -> String {
    format!(
        "s.{frame_id}.{seq}.{total}.{}.{}.{}",
        encode_chunk(chunk),
        sanitize_agent(label),
        suffix
    )
}

pub fn poll_name(label: &str, suffix: &str) -> String {
    format!("p.{}.{}", sanitize_agent(label), suffix)
}

#[derive(Debug, PartialEq, Eq)]
pub struct SendFragment {
    pub frame_id: String,
    pub seq: usize,
    pub total: usize,
    pub agent: String,
    pub chunk: Vec<u8>,
}

pub fn parse_send_name(name: &str, suffix: &str) -> Option<SendFragment> {
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() != 7 || labels[0] != "s" || labels[6] != suffix {
        return None;
    }
    Some(SendFragment {
        frame_id: labels[1].to_string(),
        seq: labels[2].parse().ok()?,
        total: labels[3].parse().ok()?,
        chunk: decode_chunk(labels[4])?,
        agent: labels[5].to_string(),
    })
}

pub fn parse_poll_name(name: &str, suffix: &str) -> Option<String> {
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() != 3 || labels[0] != "p" || labels[2] != suffix {
        return None;
    }
    Some(labels[1].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_round_trip() {
        let name = send_name("ab12cd34", 1, 3, b"hello world", "agent-1", DEFAULT_SUFFIX);
        let packet = build_query(7, &name);
        let query = parse_query(&packet).expect("query");
        assert_eq!(query.id, 7);
        assert_eq!(query.qtype, RECORD_TXT);
        let fragment = parse_send_name(&query.name, DEFAULT_SUFFIX).expect("fragment");
        assert_eq!(fragment.frame_id, "ab12cd34");
        assert_eq!(fragment.seq, 1);
        assert_eq!(fragment.total, 3);
        assert_eq!(fragment.chunk, b"hello world");
        assert_eq!(fragment.agent, "agent-1");
    }

    #[test]
    fn response_carries_multiple_txt_strings() {
        let name = poll_name("Agent 2", DEFAULT_SUFFIX);
        assert_eq!(name, "p.agent-2.c2t");
        let packet = build_response(9, &name, &["C2F1|a|0|1|aGk", "second"]);
        let (id, texts) = parse_response(&packet).expect("response");
        assert_eq!(id, 9);
        assert_eq!(texts, vec!["C2F1|a|0|1|aGk", "second"]);
    }

    #[test]
    fn rejects_foreign_names() {
        assert!(parse_poll_name("www.example.com", DEFAULT_SUFFIX).is_none());
        assert!(parse_send_name("p.agent.c2t", DEFAULT_SUFFIX).is_none());
        assert!(parse_send_name("s.id.x.3.chunk.agent.c2t", DEFAULT_SUFFIX).is_none());
    }

    #[test]
    fn chunk_round_trip_and_size() {
        let data = vec![0xABu8; MAX_CHUNK];
        let encoded = encode_chunk(&data);
        assert!(encoded.len() <= 63);
        assert_eq!(decode_chunk(&encoded).unwrap(), data);
    }
}
