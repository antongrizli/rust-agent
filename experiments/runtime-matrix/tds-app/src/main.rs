mod mars;
include!("../../request_driver.rs");
use tiberius::{AuthMethod, Client, Config};
use tokio_util::compat::TokioAsyncWriteCompatExt;
async fn exercise() {
    let mut config = Config::new();
    config.host("127.0.0.1");
    config.port(1433);
    if std::env::var("MATRIX_PASSWORD").is_ok() {
        config.encryption(tiberius::EncryptionLevel::Required);
        config.trust_cert(); // isolated SQL Server generates a self-signed certificate
    } else {
        config.encryption(tiberius::EncryptionLevel::NotSupported);
    }
    config.authentication(AuthMethod::sql_server(
        "sa",
        std::env::var("MATRIX_PASSWORD").unwrap_or("SECRET_login".into()),
    ));
    let tcp = tokio::net::TcpStream::connect(config.get_addr())
        .await
        .unwrap();
    if std::env::var("MARS").as_deref() == Ok("1") {
        return mars::exercise(config, tcp).await;
    }
    let mut client = Client::connect(config, tcp.compat_write()).await.unwrap();
    client
        .simple_query("SELECT 'SECRET_literal'")
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    client
        .query("SELECT @P1", &[&"SECRET_bind"])
        .await
        .unwrap()
        .into_results()
        .await
        .unwrap();
    let err = async {
        client
            .simple_query("SELECT 1/0")
            .await?
            .into_results()
            .await
    }
    .await
    .unwrap_err();
    assert_eq!(err.code(), Some(8134));
}
