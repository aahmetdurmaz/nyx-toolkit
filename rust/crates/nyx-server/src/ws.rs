use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use nyx_registry::Transport;

use crate::link::{Frame, LinkSink, LinkStream};
use crate::AppState;

pub struct WsSink(pub SplitSink<WebSocket, Message>);

impl LinkSink for WsSink {
    async fn send(&mut self, frame: Frame) -> std::io::Result<()> {
        let message = match frame {
            Frame::Text(text) => Message::Text(text.into()),
            Frame::Binary(data) => Message::Binary(data.into()),
            Frame::Ping => Message::Ping(Bytes::new()),
            Frame::Pong => Message::Pong(Bytes::new()),
            Frame::Close => Message::Close(None),
        };
        self.0
            .send(message)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))
    }
}

pub struct WsStream(pub SplitStream<WebSocket>);

impl LinkStream for WsStream {
    async fn recv(&mut self) -> std::io::Result<Option<Frame>> {
        let Some(message) = self.0.next().await else {
            return Ok(None);
        };
        let message = message.map_err(|error| std::io::Error::other(error.to_string()))?;
        Ok(Some(match message {
            Message::Text(text) => Frame::Text(text.to_string()),
            Message::Binary(data) => Frame::Binary(data.to_vec()),
            Message::Ping(_) => Frame::Ping,
            Message::Pong(_) => Frame::Pong,
            Message::Close(_) => return Ok(None),
        }))
    }
}

pub async fn handle_socket(socket: WebSocket, state: Arc<AppState>, origin: String) {
    let (sink, stream) = socket.split();
    crate::link::serve(state, WsSink(sink), WsStream(stream), Transport::Ws, origin).await;
}
