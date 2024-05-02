#![deny(clippy::unwrap_used, clippy::expect_used)]
extern crate hashassin_core;
use anyhow::Result; //rmvd anyhow
                    // use clap::Args;
use clap::{Parser, Subcommand};
use commands::crack::CrackOpts;
use commands::gen_hashes::HashOpts;
use commands::gen_passwords::PasswordOpts;
use commands::gen_rainbow_table::GenRainbowOpts;
use commands::server::ServerOpts;
// use commands::get_rainbow_table::GetRainbowOpts;
use dotenvy::dotenv;
use tracing::info;

mod commands;
// parse which operation you wanna do
#[derive(Parser, Debug, Clone)]
struct Opts {
    #[clap(subcommand)]
    command: Command,
}
//enum of stuct Opts, uses input to run gen-passwords or gen-hashes
#[derive(Subcommand, Debug, Clone)]
enum Command {
    /// Password Generation
    GenPasswords(PasswordOpts),
    /// Hashing
    GenHashes(HashOpts),
    /// Generate Rainbow Table
    GenRainbowTable(GenRainbowOpts),
    /// Crack Hashes using Rainbow Table
    Crack(CrackOpts),
    /// Create server that will provide a multi-user, interactive version of crack
    Server(ServerOpts),
}

#[tokio::main]
async fn main() -> Result<()> {
    dotenv().ok();
    let opts = Opts::parse();
    tracing_subscriber::fmt::init();
    info!("opts: {opts:?}");

    match opts.command {
        //Command::PassGen(opts) => commands::pass_gen::pass_gen(opts),
        Command::GenHashes(opts) => commands::gen_hashes::gen_hashes(opts)?,
        Command::GenPasswords(opts) => commands::gen_passwords::gen_passwords(opts)?,
        Command::GenRainbowTable(opts) => commands::gen_rainbow_table::gen_rainbow_table(opts)?,
        Command::Crack(opts) => commands::crack::crack(opts)?,
        Command::Server(opts) => commands::server::server(opts).await?,
    }
    Ok(())
}
