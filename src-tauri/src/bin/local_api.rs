#[tokio::main]
async fn main() {
    let port = macguardian_lib::api::resolve_port();
    println!("Mac Guardian Rust API listening on port {port}");
    if let Err(err) = macguardian_lib::api::serve(port).await {
        eprintln!("Failed to bind local_api: {err}");
        std::process::exit(1);
    }
}
