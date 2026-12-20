#[tokio::main]
async fn main() {
    std::process::exit(homebrew_server::cli::main(notes::app, vec![]).await);
}
