use anyhow::{anyhow, Context, Result}; //anyhow,
use clap::Args;
use crossbeam_channel::{Receiver, Sender};
use std::{
    //cmp,
    cmp,
    fs::File,
    io::{BufRead, BufReader, Write},
    num::NonZeroUsize,
    path::PathBuf,
    thread, //thread,
};

use tracing::info;
// use hashassin_core::gen_password;
// let pass = gen_password(params.0, params.1);   just set min max as password size to use this function
use hashassin_core::{hash_password, reduction_function, HashAlgo};

//use crate::commands::gen_hashes::gen_hashes; //use this to make the chains use md5 for now

#[derive(Args, Debug, Clone)]
pub(crate) struct GenRainbowOpts {
    /// password list to use in creating the rainbow table
    #[clap(long)]
    in_path: PathBuf,

    /// The path to output file
    #[clap(long)]
    out_path: Option<PathBuf>, //some(file) or none(stdout)

    #[clap(long)]
    test_file: Option<PathBuf>,

    /// Number of threads to use
    #[clap(long, default_value = "1")]
    threads: NonZeroUsize,

    // made a u32 to work with the gen passwords need to add check for zero
    /// The number of characters in the passwords for this rainbow table
    #[clap(long, default_value = "4")]
    password_length: NonZeroUsize,

    /// The number of links generated chains should have
    #[clap(long, default_value = "5")]
    num_links: NonZeroUsize,

    #[clap(long, default_value = "md5")]
    algorithm: HashAlgo,
}

/// This creates chains of given length num-links and it creates a chain for every password in the file it is provided by --in-path.
/// This is how a link works and this process repeats for however long the chains are:
/// plaintext -> hash(plaintext) -> reduce(hash(plaintext)) -> plaintext2
/// The start and end of the chain are saved to a file in the following format start/tend with each chain on its own line.

pub(crate) fn gen_rainbow_table(opts: GenRainbowOpts) -> Result<()> {
    // I think eventually we will just be reading from a file with pregenerated passwords and
    let input_file = File::open(opts.in_path)?;
    let reader = BufReader::new(input_file);

    let (tx_line, rx_line): (Sender<String>, Receiver<String>) = crossbeam_channel::unbounded();
    let (tx_results, rx_results) = std::sync::mpsc::channel();

    //this should be for printing intermediates
    let (tx_intermediate, rx_intermediate) = std::sync::mpsc::channel();

    let mut threads = vec![];
    //tempory for writeing to file - gonna need to rework everything to get it to work with threads tokio and the server
    //let outfile = File::create(opts.out_path).context("failed output")?;
    //let mut writer = BufWriter::new(outfile);

    let max_threads = std::usize::MAX;
    let num_threads = cmp::min(opts.threads.get(), max_threads);
    let num_threads = cmp::max(num_threads, 1);

    let algo = opts.algorithm;

    for _ in 0..num_threads {
        let test_file = opts.test_file.clone();
        let rx_line = rx_line.clone();
        let tx_results = tx_results.clone();
        let tx_intermediate = tx_intermediate.clone();
        let algo = algo.clone();
        let thread = thread::spawn(move || -> Result<()> {
            //let start_pass = gen_password(opts.password_length, opts.password_length); // Generate a new starting password for each link
            while let Ok(start_pass) = rx_line.recv() {
                //need to replace this gen_passwords with a file read buffer of some sort
                let mut current_pass = start_pass.clone();
                if test_file.is_some() {
                    let hashed_intermediate = hash_password(algo.clone(), &current_pass.clone())?;
                    tx_intermediate.send(hashed_intermediate)?;
                }

                // Process the link
                //moved round here
                let total_links = opts.num_links.into();
                for round in 0..total_links {
                    //hash plaintext password

                    let hash_result = hash_password(algo.clone(), &current_pass)
                        .context("Failed to hash password")?;

                    let hash_algo = match algo.clone() {
                        HashAlgo::Md5 => Vec::from(&hash_result[0..16]),
                        HashAlgo::Sha256 => Vec::from(&hash_result[0..32]),
                        _ => return Err(anyhow!("Hash Algorithm must be md5 or sha256")),
                    };
                    //hash function returns hex string so need to decode this to bytes consider changing the hash function to speed up prgram
                    //let hash_bytes = hex::decode(&hash_result).context("Failed to decode string")?;
                    // let mut hash_array = vec![0u8; 16]; // Assume using MD5
                    // hash_array.copy_from_slice(&hash_result);
                    let round_u128  = round.try_into().map_err(|e| anyhow!("error converting the usize to u128 in rainbow rable variable is {round} - might be NonZeroUsize issue - {:?}", e))?;
                    current_pass = reduction_function(
                        &hash_algo,
                        round_u128,
                        opts.password_length,
                        algo.clone(),
                    )?;
                    //for loading bar
                    if test_file.is_some() && round != total_links - 1 {
                        let hashed_intermediate =
                            hash_password(algo.clone(), &current_pass.clone())?;
                        //generate some intermediate hashes
                        //println!("{:?}", hex::encode(hashed_intermediate.clone()));
                        tx_intermediate.send(hashed_intermediate)?;
                        //tx_intermediate.send(current_pass.clone())?;
                    }
                }

                // Write the starting and ending passwords of each link to the output file separated by a tab
                // ASK if it should be on newline for each link or not
                //writeln!(writer, "{:?}\t{:?}", start_pass, current_pass).context("Failed to write to file")?;
                info!("{:?}\t{:?}", start_pass, current_pass);
                let table_line = format!("{}\t{}", start_pass, current_pass);
                tx_results.send(table_line.into_bytes())?;
            }

            Ok(())
        });
        threads.push(thread);
    }
    for line in reader.lines() {
        let line = line?;
        info!("sending line '{line}' to be hashed");
        tx_line.send(line)?;
    }
    // handles printing to file or stdout<defualt> based out-path paremter
    if opts.test_file.clone().is_some() {
        let print_thread = thread::spawn(move || -> Result<()> {
            if let Some(out_file) = opts.out_path {
                //OpenOptions::new() here would give more options but might not
                let mut out = File::create(out_file)?;
                info!("writing to file");
                while let Ok(table_line) = rx_results.recv() {
                    //write everything in buffer to file
                    out.write_all(&table_line)?;
                    out.write_all(b"\n")?;
                }
                Ok(())
            } else {
                // let mut out = std::io::stdout().lock();
                info!("Writing to stdout");
                while let Ok(table_line) = rx_results.recv() {
                    //write everything in buffer to stdout
                    //put lock in here for logging to stop it from hanging
                    //gets the lock print the hash the releases the lock allowing logging to continue
                    let mut out = std::io::stdout().lock();
                    out.write_all(&table_line)?;
                    out.write_all(b"\n")?;
                    drop(out);
                }

                Ok(())
            }
        });
        threads.push(print_thread);
    }

    let print_intermediate = thread::spawn(move || -> Result<()> {
        if let Some(test_file) = opts.test_file {
            //OpenOptions::new() here would give more options but might not
            let mut out = File::create(test_file)?;
            info!("writing intermediate to file");
            while let Ok(pass) = rx_intermediate.recv() {
                //write everything in buffer to file
                out.write_all(&pass)?;
                //out.write_all(b"\n")?;
            }
            Ok(())
        } else {
            Ok(())
        }
    });
    threads.push(print_intermediate);

    //thread clean up without using unwrap
    drop(tx_line);
    drop(tx_results);
    drop(tx_intermediate);

    for thread in threads {
        thread
            .join()
            .map_err(|_e| anyhow!("Failed to join thread"))??;
    }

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
