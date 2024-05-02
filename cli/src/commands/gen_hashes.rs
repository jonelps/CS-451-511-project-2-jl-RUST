//! cargo run -- gen-hashes --in-path path-to-file --threads #-of-threads --algorithm algo-name --out-path path-to-file
// /#![doc = r"cargo run -- gen-hashes --in-path path-to-file --threads #-of-threads --algorithm algo-name --out-path path-to-file"]  this is from the compiler not sure what it does
// TODO
// - add documentation using ///
// - add logging
// - add error handling
// - check everything over
// - handle errors

use anyhow::{anyhow, Result};
use clap::Args; //ValueEnum
use crossbeam_channel::{Receiver, Sender}; //removed unbounded, for compiler warning
use hashassin_core::{hash_password, HashAlgo};
use std::{
    cmp,
    fs::File,
    io::{BufRead, BufReader, Write}, // rmvd Read,
    num::NonZeroUsize,
    path::PathBuf,
    thread,
};
use tracing::info; //use debug and warn if needed

/// contains the paramaters of gen-hashes
#[derive(Args, Debug, Clone)]
pub(crate) struct HashOpts {
    /// The path to password file
    #[clap(long)]
    in_path: PathBuf,

    /// Number of threads to use
    #[clap(long, default_value = "1")]
    threads: NonZeroUsize,

    /// The path to output file
    #[clap(long)]
    out_path: Option<PathBuf>, //some(file) or none(stdout)

    //allow options for other hashing algos sha256, sha512, md-5
    //HashAlgo uses num above has 4 options
    //Argon2 is supposed to be like the standard for password hashing
    /// algorithms to choose from: argon2, ascon, sha3-512, sha3-256, sha512, sha256, md5
    #[clap(long, default_value = "md5")]
    algorithm: HashAlgo,
}

/// Reads from password file, hashes passwords using selected algorithm, then returns hashed passwords to output file or defaults to stdout
pub(crate) fn gen_hashes(opts: HashOpts) -> Result<()> {
    let input_file = File::open(opts.in_path)?;

    let reader = BufReader::new(input_file);

    //sets up the channels for sending lines to worker threads and for recieving hashed lines
    let (tx_line, rx_line): (Sender<String>, Receiver<String>) = crossbeam_channel::unbounded();
    let (tx_hash, rx_hash) = std::sync::mpsc::channel();
   

    let mut threads = vec![];
    let algo = opts.algorithm;
    info!("Using the {algo:?} hashing algorithm");

    let max_threads = std::usize::MAX;
    let num_threads = cmp::min(opts.threads.get(), max_threads);
    //make sure user cant select 0 threads
    let num_threads = cmp::max(num_threads, 1);
    //println!("number of threads = {num_threads} and max threads = {max_threads}");
    info!("number of threads being used = {num_threads} and max threads allowed = {max_threads}");

    // spawn hashing worker threads that recieve passwords through crossbeam channel then call hash_passwords on them to hash each password using selected algorithm
    for _ in 0..num_threads {
        let rx_line = rx_line.clone();
        let tx_hash = tx_hash.clone();
        let algo_clone = algo.clone();
        let thread = thread::spawn(move || -> Result<()> {
            while let Ok(password) = rx_line.recv() {
                //    GET THIS TO WORK AND MATCH ON DIFFERENT HASHING ALGO
                // try to use generics for digest in libcrypto
                let hash_result = hash_password(algo_clone.clone(), &password);
                //maybe make debug
                info!("hashing password {}", &password);
                // checks what is returned from hash_password
                match hash_result {
                    Ok(hash) => {
                        // this will print the algo(password) => hashed_password
                        info!("{algo_clone:?}({}) => '{hash:?}'", &password);
                        //tx_hash.send(format!("{hash:?}"))?
                        //for testing
                        // use python scripts
                        // let hex_hash = hex::encode(&hash); // Convert hash bytes to a hex string
                        // println!("{hex_hash}");
                        //got rid of the format! as it wants raw bytes not string
                        //println!("{}", hex::encode(hash.clone()));
                        tx_hash.send(hash)?;
                    }
                    Err(e) => eprintln!("Error hashing password: {:?}", e),
                }
            }
            Ok(())
        });
        threads.push(thread);
    }
    // reads lines from the file and sends them to the worker threads - this is the main thread everythintg else waits for this to send lines

    // reads from file, sends password string through cross beam channel to worker threads that do hashing.
    for line in reader.lines() {
        let line = line?;
        info!("sending line '{line}' to be hashed");
        tx_line.send(line)?;
    }
    // handles printing to file or stdout<defualt> based out-path paremter
    let print_thread = thread::spawn(move || -> Result<()> {
        if let Some(out_file) = opts.out_path {
            //OpenOptions::new() here would give more options but might not
            let mut out = File::create(out_file)?;
            info!("writing to file");
            while let Ok(hash) = rx_hash.recv() {
                //write everything in buffer to file
                out.write_all(&hash)?;
            }
            Ok(())
        } else {
            // let mut out = std::io::stdout().lock();
            info!("Writing to stdout");
            while let Ok(hash) = rx_hash.recv() {
                //write everything in buffer to stdout
                //put lock in here for logging to stop it from hanging
                //gets the lock print the hash the releases the lock allowing logging to continue
                let mut out = std::io::stdout().lock();
                out.write_all(&hash)?;
                drop(out);
            }

            Ok(())
        }
    });

    threads.push(print_thread);

    //thread clean up without using unwrap
    drop(tx_line);
    drop(tx_hash);

    for thread in threads {
        thread
            .join()
            .map_err(|_e| anyhow!("Failed to join thread"))??;
    }

    Ok(())
}
