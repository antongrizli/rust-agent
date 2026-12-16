use std::{net::TcpStream, time::Duration};
const ADDR: &str = "127.0.0.1:18765";

#[rocket::get("/ok")]
fn ok() -> &'static str {
    "ok"
}
#[rocket::get("/fail")]
fn fail() -> rocket::response::status::Custom<&'static str> {
    rocket::response::status::Custom(rocket::http::Status::ServiceUnavailable, "no")
}
#[salvo::handler]
async fn salvo_ok() -> &'static str {
    "ok"
}
#[salvo::handler]
async fn salvo_fail(res: &mut salvo::Response) {
    res.status_code(salvo::http::StatusCode::SERVICE_UNAVAILABLE);
    res.render("no");
}
#[poem::handler]
fn poem_ok() -> &'static str {
    "ok"
}
#[poem::handler]
fn poem_fail() -> (poem::http::StatusCode, &'static str) {
    (poem::http::StatusCode::SERVICE_UNAVAILABLE, "no")
}

async fn serve(server: &str) {
    match server {
        "warp" => {
            use warp::Filter;
            let routes = warp::path("ok").map(|| "ok").or(warp::path("fail").map(|| {
                warp::reply::with_status("no", warp::http::StatusCode::SERVICE_UNAVAILABLE)
            }));
            warp::serve(routes).run(([127, 0, 0, 1], 18765)).await;
        }
        "rocket" => {
            let cfg = rocket::Config::figment()
                .merge(("port", 18765))
                .merge(("log_level", "off"));
            rocket::custom(cfg)
                .mount("/", rocket::routes![ok, fail])
                .launch()
                .await
                .unwrap();
        }
        "salvo" => {
            use salvo::prelude::*;
            let router = Router::new()
                .push(Router::with_path("ok").get(salvo_ok))
                .push(Router::with_path("fail").get(salvo_fail));
            Server::new(TcpListener::new(ADDR).bind().await)
                .serve(router)
                .await;
        }
        "poem" => {
            let routes = poem::Route::new()
                .at("/ok", poem::get(poem_ok))
                .at("/fail", poem::get(poem_fail));
            poem::Server::new(poem::listener::TcpListener::bind(ADDR))
                .run(routes)
                .await
                .unwrap();
        }
        "tide" => {
            let mut app = tide::new();
            app.at("/ok").get(|_| async { Ok("ok") });
            app.at("/fail").get(|_| async {
                let mut r = tide::Response::new(503);
                r.set_body("no");
                Ok(r)
            });
            app.listen(ADDR).await.unwrap();
        }
        _ => panic!(),
    }
}
fn request(client: &str) {
    for _ in 0..200 {
        if TcpStream::connect(ADDR).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let isahc = (client == "isahc").then(|| isahc::HttpClient::new().unwrap());
    let surf = (client == "surf").then(surf::Client::new);
    for (path, code, body) in [("ok", 200u16, "ok"), ("fail", 503, "no")] {
        let scheme = if std::env::var("WEB_TLS").as_deref() == Ok("1") {
            "https"
        } else {
            "http"
        };
        let url = format!("{scheme}://127.0.0.1:18766/{path}");
        let auth = "Bearer SECRET_web";
        if let Some(http) = &isahc {
            use isahc::ReadResponseExt;
            let req = isahc::Request::get(url)
                .header("Authorization", auth)
                .body(())
                .unwrap();
            let mut r = http.send(req).unwrap();
            assert_eq!(r.status(), code);
            assert_eq!(r.text().unwrap(), body);
        } else {
            async_std::task::block_on(async {
                let mut r = surf
                    .as_ref()
                    .unwrap()
                    .get(url)
                    .header("Authorization", auth)
                    .await
                    .unwrap();
                assert_eq!(u16::from(r.status()), code);
                assert_eq!(r.body_string().await.unwrap(), body);
            });
        }
    }
}
#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let server = args.next().unwrap();
    let client = args.next().unwrap();
    tokio::select! {
        _=serve(&server)=>panic!("server exited"),
        result=tokio::task::spawn_blocking(move||request(&client))=>result.unwrap(),
    }
}
