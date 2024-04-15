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

    let algo = HashAlgo::Md5;
    let pass_len = opts.password_length;
    //get starting password -> hash it -> reduce has to get new password(repeat number of times for all possible valid password and store first and last for each link length)

    let total_password_space = 95f64.powf(opts.password_length as f64) as u128;
    //calculates length of each link
    let link_length = total_password_space / opts.num_links;

    //progress bar as this is gonna take liek 20 mins - get rid of the unwrap here
    // more examples: https://github.com/console-rs/indicatif/blob/f533fbe37721fa766a972a30905b8a5b62613fa9/examples/long-spinner.rs
    let pb = ProgressBar::new((opts.num_links * link_length) as u64);
    let style = ProgressStyle::with_template("{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({eta})");
    match style {
        Ok(s) => pb.set_style(s.progress_chars("#>-")),
        Err(e) => {
            eprintln!("progress bar failed: {}", e);
            pb.set_style(ProgressStyle::default_bar()); // probably not necessary
        }
    }

    for _ in 0..opts.num_links {
        let start_pass = gen_password(pass_len, pass_len); // Generate a new starting password for each link
        let mut current_pass = start_pass.clone();

        // Process the link
        for _ in 0..link_length {
            //hash plaintext password

            //gotta finalize implementation and then move things that can be used in crack to lib.rs
            let hash_result = hash_password(algo.clone(), &current_pass).context("Failed to hash password")?;
            let hash_bytes = hex::decode(&hash_result).context("Failed to decode string")?;
            let mut hash_array = [0u8; 16]; // Assume using MD5
            hash_array.copy_from_slice(&hash_bytes);

            current_pass = reduction_function(&hash_array, opts.num_links, pass_len);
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
