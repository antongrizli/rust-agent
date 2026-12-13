use axum::{
    Router,
    extract::{Path, State},
    routing::get,
};
use reqwest::Client;

async fn order(Path(id): Path<u64>, State((client, base)): State<(Client, String)>) -> String {
    let stock = client.get(format!("{base}/stock/{id}")).send();
    let price = client.get(format!("{base}/price/{id}")).send();
    let (a, b) = tokio::try_join!(stock, price).expect("downstream unavailable");
    format!("{},{}", a.status().as_u16(), b.status().as_u16())
}

#[tokio::main]
async fn main() {
    let base = std::env::var("DOWNSTREAM").expect("missing DOWNSTREAM");
    let app = Router::new()
        .route("/orders/{id}", get(order))
        .with_state((Client::new(), base));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    println!("{}", listener.local_addr().unwrap());
    axum::serve(listener, app).await.unwrap();
}
