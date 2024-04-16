use anyhow::{Context, Result}; //anyhow,
use clap::Args;
use std::{
    //cmp,
    fs::File,
    io::{BufWriter, Write}, // rmvd Read, BufRead, BufReader,
    num::NonZeroUsize,
    path::PathBuf,
    //thread,
};
//use tracing::info;
// loading bar if this thing starts to take very long
use indicatif::{ProgressBar, ProgressStyle}; // ProgressState,

// use hashassin_core::gen_password;
// let pass = gen_password(params.0, params.1);   just set min max as password size to use this function
use hashassin_core::{gen_password, hash_password, reduction_function, HashAlgo}; //use this to make the chains use md5 for now

#[derive(Args, Debug, Clone)]
pub(crate) struct GenRainbowOpts {
    #[clap(long)]
    in_path: PathBuf,

    /// Number of threads to use
    #[clap(long, default_value = "1")]
    threads: NonZeroUsize,

    /// The path to output file
    #[clap(long)]
    out_path: PathBuf, //some(file) or none(stdout)

    // made a u32 to work with the gen passwords need to add check for zero
    /// The number of characters in the passwords for this rainbow table
    #[clap(long, default_value = "4")]
    password_length: u32,

    /// The number of links generated chains should have
    #[clap(long, default_value = "5")]
    num_links: u128,
}

/*
this is how a link works and this process repeats for however long the links are
plaintext -> hash(plaintext) -> reduce(hash(plaintext)) -> plaintext2
 */
pub(crate) fn gen_rainbow_table(opts: GenRainbowOpts) -> Result<()> {
    // I think eventually we will just be reading from a file with pregenerated passwords and
    //let input_file = File::open(opts.in_path)?;

    //tempory for writeing to file - gonna need to rework everything to get it to work with threads tokio and the server
    let outfile = File::create(opts.out_path).context("failed output")?;
    let mut writer = BufWriter::new(outfile);

    //get starting password -> hash it -> reduce has to get new password(repeat number of times for all possible valid password and store first and last for each link length)
    // if this number gets too big use num library he talked about in class
    let total_password_space: u128 = 95u128.pow(opts.password_length.clone() as u32);
    let link_length = total_password_space / opts.num_links as u128;

    //progress bar as this is gonna take liek 20 mins - get rid of the unwrap here
    // more examples: https://github.com/console-rs/indicatif/blob/f533fbe37721fa766a972a30905b8a5b62613fa9/examples/long-spinner.rs
    let pb = ProgressBar::new((opts.num_links * link_length) as u64);
    let style = ProgressStyle::with_template("{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({eta})");
    match style {
        //gets rid of unwrap
        Ok(s) => pb.set_style(s.progress_chars("#>-")),
        Err(e) => {
            eprintln!("progress bar failed: {}", e);
            pb.set_style(ProgressStyle::default_bar()); // probably not necessary
        }
    }

    let algo = HashAlgo::Md5;

    for _ in 0..opts.num_links {
        //need to replace this gen_passwords with a file read buffer of some sort
        let start_pass = gen_password(opts.password_length.clone(), opts.password_length.clone()); // Generate a new starting password for each link
        let mut current_pass = start_pass.clone();

        // Process the link
        //moved round here
        for round in 0..link_length {
            //hash plaintext password

            //gotta finalize implementation and then move things that can be used in crack to lib.rs
            let hash_result =
                hash_password(algo.clone(), &current_pass).context("Failed to hash password")?;
            //hash function returns hex string so need to decode this to bytes consider changing the hash function to speed up prgram
            //let hash_bytes = hex::decode(&hash_result).context("Failed to decode string")?;
            let mut hash_array = vec![0u8; 16]; // Assume using MD5
            hash_array.copy_from_slice(&hash_result);

            current_pass = match reduction_function(&hash_array, round, opts.password_length) {
                Ok(text) => text,
                Err(e) => return Err(e.context("Failed to reduce hash")),
            };
            //for loading bar
            pb.inc(1);
        }

        // Write the starting and ending passwords of each link to the output file separated by a tab
        // ASK if it should be on newline for each link or not
        writeln!(writer, "{}\t{}", start_pass, current_pass).context("Failed to write to file")?;
    }

    pb.finish_with_message("Generation complete");
    Ok(())
}

// fn get_hash_size(algorithm: &HashAlgo) -> usize {
//     match algorithm {
//         HashAlgo::Md5 => 16,
//         HashAlgo::Sha256 => 32,
//         //adding this case i dont think argon would even work for this because it uses a salt but can play around with others later
//         _ => 64,

//     }
// }
