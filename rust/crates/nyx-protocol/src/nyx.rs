
use std::collections::{BTreeMap, VecDeque};

use serde_json::{json, Value};

use crate::{b64_decode, b64_encode};

pub const VERSION: u8 = 1;
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024;

pub const FLAG_FIN: u8 = 0b0001;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Json,
    Task,
    Done,
    Out,
    PtyOpen,
    PtyIn,
    PtyOut,
    PtyResize,
    PtyClose,
    Ping,
    Pong,
    Ack,
}

impl Kind {
    pub fn code(self) -> u8 {
        match self {
            Kind::Task => 2,
            Kind::Done => 3,
            Kind::Out => 4,
            Kind::PtyOpen => 5,
            Kind::PtyIn => 6,
            Kind::PtyOut => 7,
            Kind::PtyResize => 8,
            Kind::PtyClose => 9,
            Kind::Ping => 10,
            Kind::Pong => 11,
            Kind::Ack => 12,
            Kind::Json => 255,
        }
    }

    pub fn from_code(code: u8) -> Option<Kind> {
        Some(match code {
            2 => Kind::Task,
            3 => Kind::Done,
            4 => Kind::Out,
            5 => Kind::PtyOpen,
            6 => Kind::PtyIn,
            7 => Kind::PtyOut,
            8 => Kind::PtyResize,
            9 => Kind::PtyClose,
            10 => Kind::Ping,
            11 => Kind::Pong,
            12 => Kind::Ack,
            255 => Kind::Json,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Incomplete,
    BadVersion(u8),
    BadKind(u8),
    BadVarint,
    TooLarge,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::Incomplete => f.write_str("incomplete"),
            DecodeError::BadVersion(v) => write!(f, "bad-version-{v}"),
            DecodeError::BadKind(k) => write!(f, "bad-kind-{k}"),
            DecodeError::BadVarint => f.write_str("bad-varint"),
            DecodeError::TooLarge => f.write_str("too-large"),
        }
    }
}

impl std::error::Error for DecodeError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub kind: Kind,
    pub flags: u8,
    pub stream: u64,
    pub seq: u64,
    pub ack: u64,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn new(kind: Kind, stream: u64, payload: Vec<u8>) -> Self {
        Packet {
            kind,
            flags: 0,
            stream,
            seq: 0,
            ack: 0,
            payload,
        }
    }

    pub fn fin(mut self) -> Self {
        self.flags |= FLAG_FIN;
        self
    }

    pub fn is_fin(&self) -> bool {
        self.flags & FLAG_FIN != 0
    }

    pub fn task(id: u64, cmd: &str) -> Self {
        let mut payload = Vec::with_capacity(cmd.len() + 4);
        put_varint(&mut payload, id);
        payload.extend_from_slice(cmd.as_bytes());
        Packet::new(Kind::Task, id, payload)
    }

    pub fn pty_resize(stream: u64, cols: u16, rows: u16) -> Self {
        let mut payload = Vec::with_capacity(4);
        put_varint(&mut payload, cols as u64);
        put_varint(&mut payload, rows as u64);
        Packet::new(Kind::PtyResize, stream, payload)
    }

    pub fn encoded_len(&self) -> usize {
        let mut scratch = Vec::with_capacity(self.payload.len() + 16);
        self.encode_into(&mut scratch);
        scratch.len()
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push((VERSION << 4) | (self.flags & 0x0f));
        out.push(self.kind.code());
        put_varint(out, self.stream);
        put_varint(out, self.seq);
        put_varint(out, self.ack);
        put_varint(out, self.payload.len() as u64);
        out.extend_from_slice(&self.payload);
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.payload.len() + 16);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(input: &[u8]) -> Result<(Packet, usize), DecodeError> {
        if input.len() < 2 {
            return Err(DecodeError::Incomplete);
        }
        let version = input[0] >> 4;
        if version != VERSION {
            return Err(DecodeError::BadVersion(version));
        }
        let flags = input[0] & 0x0f;
        let kind = Kind::from_code(input[1]).ok_or(DecodeError::BadKind(input[1]))?;
        let mut at = 2;
        let stream = get_varint(input, &mut at)?;
        let seq = get_varint(input, &mut at)?;
        let ack = get_varint(input, &mut at)?;
        let len = get_varint(input, &mut at)?;
        if len > MAX_PAYLOAD as u64 {
            return Err(DecodeError::TooLarge);
        }
        let len = len as usize;
        if input.len() < at + len {
            return Err(DecodeError::Incomplete);
        }
        let payload = input[at..at + len].to_vec();
        Ok((
            Packet {
                kind,
                flags,
                stream,
                seq,
                ack,
                payload,
            },
            at + len,
        ))
    }

    pub fn as_task(&self) -> Option<(u64, String)> {
        if self.kind != Kind::Task {
            return None;
        }
        let mut at = 0;
        let id = get_varint(&self.payload, &mut at).ok()?;
        let cmd = std::str::from_utf8(&self.payload[at..]).ok()?.to_string();
        Some((id, cmd))
    }

    pub fn as_resize(&self) -> Option<(u16, u16)> {
        if self.kind != Kind::PtyResize {
            return None;
        }
        let mut at = 0;
        let cols = get_varint(&self.payload, &mut at).ok()?;
        let rows = get_varint(&self.payload, &mut at).ok()?;
        Some((u16::try_from(cols).ok()?, u16::try_from(rows).ok()?))
    }

    pub fn done(task: u64, state: DoneState, exit_code: Option<i64>, output: &str) -> Self {
        let mut payload = Vec::with_capacity(output.len() + 16);
        put_varint(&mut payload, task);
        payload.push(state as u8 | if exit_code.is_some() { 0x80 } else { 0 });
        if let Some(code) = exit_code {
            put_varint(&mut payload, zigzag(code));
        }
        payload.extend_from_slice(output.as_bytes());
        Packet::new(Kind::Done, task, payload).fin()
    }

    pub fn as_done(&self) -> Option<(u64, DoneState, Option<i64>, String)> {
        if self.kind != Kind::Done {
            return None;
        }
        let mut at = 0;
        let task = get_varint(&self.payload, &mut at).ok()?;
        let state_byte = *self.payload.get(at)?;
        let state = DoneState::from_code(state_byte & 0x7f)?;
        at += 1;
        let exit = if state_byte & 0x80 != 0 {
            Some(unzigzag(get_varint(&self.payload, &mut at).ok()?))
        } else {
            None
        };
        let output = String::from_utf8_lossy(&self.payload[at..]).into_owned();
        Some((task, state, exit, output))
    }

    pub fn from_value(value: &Value) -> Packet {
        let fallback = || Packet::new(Kind::Json, 0, serde_json::to_vec(value).unwrap_or_default());
        let Some(kind) = value.get("type").and_then(Value::as_str) else {
            return fallback();
        };
        let u64_of = |key: &str| value.get(key).and_then(Value::as_u64);
        match kind {
            "task" => match (u64_of("id"), value.get("cmd").and_then(Value::as_str)) {
                (Some(id), Some(cmd)) => Packet::task(id, cmd),
                _ => fallback(),
            },
            "done" => {
                let state = value
                    .get("state")
                    .and_then(Value::as_str)
                    .and_then(DoneState::parse);
                match (u64_of("task"), state) {
                    (Some(task), Some(state)) => Packet::done(
                        task,
                        state,
                        value.get("exitCode").and_then(Value::as_i64),
                        value.get("output").and_then(Value::as_str).unwrap_or(""),
                    ),
                    _ => fallback(),
                }
            }
            "pty-in" | "pty-out" => {
                match value
                    .get("data")
                    .and_then(Value::as_str)
                    .and_then(b64_decode)
                {
                    Some(bytes) => {
                        let kind = if kind == "pty-in" {
                            Kind::PtyIn
                        } else {
                            Kind::PtyOut
                        };
                        Packet::new(kind, 1, bytes)
                    }
                    None => fallback(),
                }
            }
            "pty-resize" => match (u64_of("cols"), u64_of("rows")) {
                (Some(c), Some(r))
                    if c > 0 && r > 0 && c <= u16::MAX as u64 && r <= u16::MAX as u64 =>
                {
                    Packet::pty_resize(1, c as u16, r as u16)
                }
                _ => fallback(),
            },
            "pty-open" => Packet::new(Kind::PtyOpen, 1, Vec::new()),
            "pty-close" => Packet::new(Kind::PtyClose, 1, Vec::new()).fin(),
            "ping" => Packet::new(Kind::Ping, 0, Vec::new()),
            "pong" => Packet::new(Kind::Pong, 0, Vec::new()),
            _ => fallback(),
        }
    }

    pub fn to_value(&self) -> Option<Value> {
        Some(match self.kind {
            Kind::Json => serde_json::from_slice(&self.payload).ok()?,
            Kind::Task => {
                let (id, cmd) = self.as_task()?;
                json!({ "type": "task", "id": id, "cmd": cmd })
            }
            Kind::Done => {
                let (task, state, exit, output) = self.as_done()?;
                json!({
                    "type": "done",
                    "task": task,
                    "state": state.as_str(),
                    "exitCode": exit,
                    "output": output,
                })
            }
            Kind::Out => json!({ "type": "out", "data": String::from_utf8_lossy(&self.payload) }),
            Kind::PtyIn => json!({ "type": "pty-in", "data": b64_encode(&self.payload) }),
            Kind::PtyOut => json!({ "type": "pty-out", "data": b64_encode(&self.payload) }),
            Kind::PtyResize => {
                let (cols, rows) = self.as_resize()?;
                json!({ "type": "pty-resize", "cols": cols, "rows": rows })
            }
            Kind::PtyOpen => json!({ "type": "pty-open" }),
            Kind::PtyClose => json!({ "type": "pty-close" }),
            Kind::Ping => json!({ "type": "ping" }),
            Kind::Pong => json!({ "type": "pong" }),
            Kind::Ack => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DoneState {
    Done = 0,
    Error = 1,
    Timeout = 2,
}

impl DoneState {
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(DoneState::Done),
            1 => Some(DoneState::Error),
            2 => Some(DoneState::Timeout),
            _ => None,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "done" => Some(DoneState::Done),
            "error" => Some(DoneState::Error),
            "timeout" => Some(DoneState::Timeout),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            DoneState::Done => "done",
            DoneState::Error => "error",
            DoneState::Timeout => "timeout",
        }
    }
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn get_varint(input: &[u8], at: &mut usize) -> Result<u64, DecodeError> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *input.get(*at).ok_or(DecodeError::Incomplete)?;
        *at += 1;
        if shift == 63 && byte > 1 {
            return Err(DecodeError::BadVarint);
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(DecodeError::BadVarint)
}

fn zigzag(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)) as u64
}

fn unzigzag(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

pub fn encode_bundle(packets: &[Packet]) -> Vec<u8> {
    let mut out = Vec::new();
    for packet in packets {
        packet.encode_into(&mut out);
    }
    out
}

pub fn decode_bundle(mut input: &[u8]) -> Result<Vec<Packet>, DecodeError> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (packet, used) = Packet::decode(input)?;
        out.push(packet);
        input = &input[used..];
    }
    Ok(out)
}

#[derive(Default)]
pub struct StreamDecoder {
    buf: Vec<u8>,
}

impl StreamDecoder {
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<Packet>, DecodeError> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut used_total = 0;
        loop {
            match Packet::decode(&self.buf[used_total..]) {
                Ok((packet, used)) => {
                    out.push(packet);
                    used_total += used;
                }
                Err(DecodeError::Incomplete) => break,
                Err(err) => {
                    self.buf.clear();
                    return Err(err);
                }
            }
        }
        self.buf.drain(..used_total);
        Ok(out)
    }
}

#[derive(Default)]
pub struct Session {
    next_seq: u64,
    recv_floor: u64,
    outbox: VecDeque<Packet>,
    unacked: BTreeMap<u64, Packet>,
    ack_owed: bool,
}

impl Session {
    pub fn new() -> Self {
        Session::default()
    }

    pub fn send(&mut self, mut packet: Packet) -> u64 {
        self.next_seq += 1;
        packet.seq = self.next_seq;
        self.outbox.push_back(packet);
        self.next_seq
    }

    pub fn pending(&self) -> usize {
        self.outbox.len()
    }

    pub fn unacked(&self) -> usize {
        self.unacked.len()
    }

    pub fn flush(&mut self, max_bytes: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(front) = self.outbox.front() {
            if !out.is_empty() && out.len() + front.encoded_len() > max_bytes {
                break;
            }
            let mut packet = self.outbox.pop_front().expect("front exists");
            packet.ack = self.recv_floor;
            packet.encode_into(&mut out);
            self.unacked.insert(packet.seq, packet);
            self.ack_owed = false;
        }
        if out.is_empty() && self.ack_owed {
            let mut ack = Packet::new(Kind::Ack, 0, Vec::new());
            ack.ack = self.recv_floor;
            ack.encode_into(&mut out);
            self.ack_owed = false;
        }
        out
    }

    pub fn receive(&mut self, bundle: &[u8]) -> Result<Vec<Packet>, DecodeError> {
        let mut delivered = Vec::new();
        for packet in decode_bundle(bundle)? {
            self.unacked.retain(|seq, _| *seq > packet.ack);
            if packet.seq == 0 {
                continue;
            }
            self.ack_owed = true;
            if packet.seq <= self.recv_floor {
                continue;
            }
            self.recv_floor = packet.seq;
            if packet.kind != Kind::Ack {
                delivered.push(packet);
            }
        }
        Ok(delivered)
    }

    pub fn requeue_unacked(&mut self) {
        let mut again: Vec<Packet> = std::mem::take(&mut self.unacked).into_values().collect();
        again.extend(self.outbox.drain(..));
        self.outbox = again.into();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_round_trips_and_has_no_magic() {
        let mut packet = Packet::task(300, "whoami /all");
        packet.seq = 7;
        packet.ack = 5;
        let bytes = packet.encode();
        assert_eq!(bytes[0], 0x10);
        let (decoded, used) = Packet::decode(&bytes).expect("decode");
        assert_eq!(used, bytes.len());
        assert_eq!(decoded, packet);
        assert_eq!(decoded.as_task(), Some((300, "whoami /all".to_string())));
    }

    #[test]
    fn header_is_small() {
        let mut packet = Packet::new(Kind::PtyOut, 1, vec![b'a'; 10]);
        packet.seq = 5;
        packet.ack = 3;
        assert_eq!(packet.encode().len(), 6 + 10);
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(Packet::decode(&[]), Err(DecodeError::Incomplete));
        assert_eq!(
            Packet::decode(&[0x20, 2, 0, 0, 0, 0]),
            Err(DecodeError::BadVersion(2))
        );
        assert_eq!(
            Packet::decode(&[0x10, 99, 0, 0, 0, 0]),
            Err(DecodeError::BadKind(99))
        );
        assert_eq!(
            Packet::decode(&[0x10, 4, 0, 0, 0, 5, 1]),
            Err(DecodeError::Incomplete)
        );
        let mut huge = vec![0x10, 4, 0, 0, 0];
        put_varint(&mut huge, MAX_PAYLOAD as u64 + 1);
        assert_eq!(Packet::decode(&huge), Err(DecodeError::TooLarge));
        assert_eq!(
            Packet::decode(&[
                0x10, 4, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01
            ]),
            Err(DecodeError::BadVarint)
        );
    }

    #[test]
    fn done_keeps_exit_code_and_negative_values() {
        for exit in [
            None,
            Some(0),
            Some(1),
            Some(-1),
            Some(i64::MIN),
            Some(i64::MAX),
        ] {
            let packet = Packet::done(9, DoneState::Error, exit, "çıktı\n");
            let (id, state, got, out) = Packet::decode(&packet.encode())
                .unwrap()
                .0
                .as_done()
                .unwrap();
            assert_eq!(
                (id, state, got, out.as_str()),
                (9, DoneState::Error, exit, "çıktı\n")
            );
        }
    }

    #[test]
    fn json_bridge_round_trips_typed_frames() {
        let frames = [
            json!({ "type": "task", "id": 4, "cmd": "dir" }),
            json!({ "type": "done", "task": 4, "state": "done", "exitCode": 0, "output": "ok" }),
            json!({ "type": "pty-out", "data": b64_encode(b"\x1b[0mhi") }),
            json!({ "type": "pty-in", "data": b64_encode(b"ls\r") }),
            json!({ "type": "pty-resize", "cols": 120, "rows": 30 }),
            json!({ "type": "pty-open" }),
            json!({ "type": "ping" }),
        ];
        for frame in frames {
            let packet = Packet::from_value(&frame);
            assert_ne!(packet.kind, Kind::Json, "{frame}");
            let back = Packet::decode(&packet.encode())
                .unwrap()
                .0
                .to_value()
                .unwrap();
            assert_eq!(back, frame);
        }
    }

    #[test]
    fn untyped_frames_ride_as_json() {
        let hello = json!({ "type": "hello", "id": "a1", "token": "t", "extra": [1, 2] });
        let packet = Packet::from_value(&hello);
        assert_eq!(packet.kind, Kind::Json);
        assert_eq!(packet.to_value().unwrap(), hello);
        let bad = json!({ "type": "task", "id": "x" });
        assert_eq!(Packet::from_value(&bad).kind, Kind::Json);
    }

    #[test]
    fn pty_bytes_are_not_base64_on_the_wire() {
        let packet =
            Packet::from_value(&json!({ "type": "pty-out", "data": b64_encode(&[0, 255, 7]) }));
        assert_eq!(packet.payload, vec![0, 255, 7]);
    }

    #[test]
    fn bundle_and_stream_decoder_agree() {
        let packets = vec![
            Packet::task(1, "a"),
            Packet::new(Kind::PtyOut, 1, vec![1, 2, 3]),
            Packet::done(1, DoneState::Done, Some(0), "x"),
        ];
        let bundle = encode_bundle(&packets);
        assert_eq!(decode_bundle(&bundle).unwrap(), packets);
        assert_eq!(
            decode_bundle(&bundle[..bundle.len() - 1]),
            Err(DecodeError::Incomplete)
        );

        let mut decoder = StreamDecoder::default();
        let mut got = Vec::new();
        for byte in &bundle {
            got.extend(decoder.feed(&[*byte]).unwrap());
        }
        assert_eq!(got, packets);
    }

    #[test]
    fn poll_mode_round_trip_with_acks() {
        let mut server = Session::new();
        let mut agent = Session::new();

        server.send(Packet::task(1, "hostname"));
        server.send(Packet::task(2, "whoami"));
        let response = server.flush(usize::MAX);
        assert_eq!(server.unacked(), 2);

        let got = agent.receive(&response).unwrap();
        assert_eq!(got.len(), 2);
        agent.send(Packet::done(1, DoneState::Done, Some(0), "PC"));
        let request = agent.flush(usize::MAX);

        let got = server.receive(&request).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(server.unacked(), 0);
        assert_eq!(got[0].as_done().unwrap().0, 1);
    }

    #[test]
    fn realtime_mode_is_flush_per_send() {
        let mut a = Session::new();
        let mut b = Session::new();
        for i in 0..3 {
            a.send(Packet::new(Kind::PtyIn, 1, vec![i]));
            let got = b.receive(&a.flush(usize::MAX)).unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].payload, vec![i]);
        }
        let ack = b.flush(usize::MAX);
        assert!(!ack.is_empty());
        assert!(a.receive(&ack).unwrap().is_empty());
        assert_eq!(a.unacked(), 0);
        assert!(b.flush(usize::MAX).is_empty());
    }

    #[test]
    fn duplicates_are_dropped_and_requeue_is_opt_in() {
        let mut a = Session::new();
        let mut b = Session::new();
        a.send(Packet::task(1, "x"));
        let wire = a.flush(usize::MAX);
        assert_eq!(b.receive(&wire).unwrap().len(), 1);
        assert!(b.receive(&wire).unwrap().is_empty(), "replayed bundle");

        a.send(Packet::task(2, "y"));
        let _lost = a.flush(usize::MAX);
        assert!(a.flush(usize::MAX).is_empty());
        a.requeue_unacked();
        let got = b.receive(&a.flush(usize::MAX)).unwrap();
        assert_eq!(got.iter().filter_map(Packet::as_task).count(), 2 - 1);
        assert_eq!(got[0].as_task().unwrap().0, 2);
    }

    #[test]
    fn flush_respects_the_byte_budget() {
        let mut a = Session::new();
        for i in 0..10 {
            a.send(Packet::new(Kind::Out, 0, vec![i; 100]));
        }
        let first = a.flush(250);
        let n = decode_bundle(&first).unwrap().len();
        assert!((1..10).contains(&n));
        assert_eq!(a.pending(), 10 - n);
        let mut a = Session::new();
        a.send(Packet::new(Kind::Out, 0, vec![0; 1000]));
        assert_eq!(decode_bundle(&a.flush(10)).unwrap().len(), 1);
    }
}
