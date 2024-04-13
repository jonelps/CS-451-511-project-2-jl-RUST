use anyhow::{anyhow, Ok, Result};
use clap::Args;
use std::{
    cmp,
    fs::File,
    io::{BufRead, BufReader, Write}, // rmvd Read,
    num::NonZeroUsize,
    path::PathBuf,
    thread,
};
use tracing::info;
// use hashassin_core::gen_password;
// let pass = gen_password(params.0, params.1);   just set min max as password size to use this function
use hashassin_core::{hash_password, reduction_function, HashAlgo}; //use this to make the chains use md5 for now

#[derive(Args, Debug, Clone)]
pub(crate) struct GenRainbowOpts {
    #[clap(long)]
    in_path: PathBuf,

    /// Number of threads to use
    #[clap(long, default_value = "1")]
    threads: NonZeroUsize,

    /// The path to output file
    #[clap(long)]
    out_path: Option<PathBuf>, //some(file) or none(stdout)

    /// The number of characters in the passwords for this rainbow table
    #[clap(long, default_value = "4")]
    password_length: NonZeroUsize,

    /// The number of links generated chains should have
    #[clap(long, default_value = "5")]
    num_links: NonZeroUsize,
}

pub(crate) fn gen_rainbow_table(opts: GenRainbowOpts) -> Result<()> {
    //get starting password -> hash it -> reduce has to get new password(repeat number of times for all possible valid password and store first and last for each link length)

    Ok(())
}
