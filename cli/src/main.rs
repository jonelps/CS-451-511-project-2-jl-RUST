#![deny(clippy::unwrap_used, clippy::expect_used)]
extern crate hashassin_core;
use anyhow::Result; //rmvd anyhow
                    // use clap::Args;
use clap::{Parser, Subcommand};
use commands::gen_hashes::HashOpts;
use commands::gen_passwords::PasswordOpts;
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
    // Hashing
    GenHashes(HashOpts),
}

fn main() -> Result<()> {
    dotenv().ok();
    let opts = Opts::parse();
    tracing_subscriber::fmt::init();
    info!("opts: {opts:?}");

    match opts.command {
        //Command::PassGen(opts) => commands::pass_gen::pass_gen(opts),
        Command::GenHashes(opts) => commands::gen_hashes::gen_hashes(opts)?,
        Command::GenPasswords(opts) => commands::gen_passwords::gen_passwords(opts)?,
    }
    Ok(())
}
