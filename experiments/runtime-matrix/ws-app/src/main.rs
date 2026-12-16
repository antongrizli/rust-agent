use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio_tungstenite::{accept_async, connect_async, tungstenite::Message};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/chat", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(socket).await.unwrap();
        assert_eq!(
            ws.next().await.unwrap().unwrap(),
            Message::text("SECRET_text")
        );
        ws.send(Message::binary(b"SECRET_binary".to_vec()))
            .await
            .unwrap();
        assert!(matches!(
            ws.next().await.unwrap().unwrap(),
            Message::Close(None)
        ));
        ws.flush().await.unwrap();
    });

    let (mut ws, response) = connect_async(url).await.unwrap();
    assert_eq!(response.status(), 101);
    ws.send(Message::text("SECRET_text")).await.unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::binary(b"SECRET_binary".to_vec())
    );
    ws.close(None).await.unwrap();
    assert!(matches!(
        ws.next().await.unwrap().unwrap(),
        Message::Close(None)
    ));
    server.await.unwrap();
}
