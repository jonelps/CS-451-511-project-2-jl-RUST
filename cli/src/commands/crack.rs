use anyhow::{anyhow, Context, Result};
use clap::Args;
use crossbeam_channel::{Receiver, Sender};
use std::{
    cmp,
    fs::File,
    io::{BufRead, BufReader, BufWriter, Read, Write}, // rmvd Read, BufRead, BufReader,
    num::NonZeroUsize,
    path::PathBuf,
    sync::Arc,
    thread,
};
use tracing::info;
// loading bar if this thing starts to take very long
use indicatif::{ProgressBar, ProgressStyle}; // ProgressState,

// use hashassin_core::gen_password;
// let pass = gen_password(params.0, params.1);   just set min max as password size to use this function
use hashassin_core::{gen_password, hash_password, reduction_function, HashAlgo}; //use this to make the chains use md5 for now
/*
TODO:
still need to get this thing to work i am messing around with the crack portion and trying to get that to work
need to make sure everything works with threads and that the threads are doing what they are supposed to
change anything that wasn't in spec from project 1 NonZeroUsize for inputs and not swampping on min max but returning error instead
gen_rainbow_tables needs to read from file not generate new passwords


need to ask professor:
if we generate a password of of n length should we be able to crack any password of n length generated
    using the same hashing and reduction functions


Then need to get that server working once everything else is working


*/






#[derive(Args, Debug, Clone)]
pub(crate) struct CrackOpts {
    #[clap(long)]
    in_path: PathBuf,

    #[clap(long)]
    rainbow_table: PathBuf,
    /// Number of threads to use
    #[clap(long, default_value = "1")]
    threads: NonZeroUsize,

    /// The path to output file
    #[clap(long)]
    out_path: Option<PathBuf>, //some(file) or none(stdout)

    // made a u32 to work with the gen passwords need to add check for zero
    /// The number of characters in the passwords for this rainbow table
    #[clap(long, default_value = "4")]
    password_length: u32,

    /// The number of links generated chains should have
    #[clap(long, default_value = "5")]
    num_links: u128,

    #[clap(long, default_value = "md5")]
    algorithm: HashAlgo,
}

pub(crate) fn crack(opts: CrackOpts) -> Result<()> {
    let input_file = File::open(opts.in_path)?;
    let mut reader = BufReader::new(input_file);
    
    
    let rainbow_table = File::open(opts.rainbow_table)?;
    let table_reader = BufReader::new(rainbow_table);
    let mut rainbow_table = Vec::new();

    for line in table_reader.lines() {
        let line = line?.trim().to_string();
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() == 2 {
            rainbow_table.push((parts[0].to_string(), parts[1].to_string()));
        }
    }
    for (start, end) in rainbow_table.clone() {
        println!("start: {start}, end = {end}");
    }

    let total_password_space: u128 = 95u128.pow(opts.password_length.clone() as u32);
    let link_length = total_password_space / opts.num_links as u128;
    //sets up the channels for sending lines to worker threads and for recieving hashed lines
    let (tx_line, rx_line): (Sender<Vec<u8>>, Receiver<Vec<u8>>) = crossbeam_channel::unbounded();
    let (tx_results, rx_results) = std::sync::mpsc::channel();

    let mut threads = vec![];
    let algo = opts.algorithm;
    //info!("Using the {algo:?} hashing algorithm");
    

    let max_threads = std::usize::MAX;
    let num_threads = cmp::min(opts.threads.get(), max_threads);
    //make sure user cant select 0 threads
    let num_threads = cmp::max(num_threads, 1);
    //println!("number of threads = {num_threads} and max threads = {max_threads}");
    info!("number of threads being used = {num_threads} and max threads allowed = {max_threads}");
    let rainbow_table = Arc::new(rainbow_table);
    // spawn hashing worker threads that recieve passwords through crossbeam channel then call hash_passwords on them to hash each password using selected algorithm
    // number of threads is the number of threads used to crack each hash
    // this way you can give each chain a thread or close to that and walk each chain
    for _ in 0..num_threads {
        let rx_line = rx_line.clone();
        let tx_results = tx_results.clone();
        let algo_clone = algo.clone();
        //might need this atomic reference for threads to access rainbow table
        let rainbow_table = Arc::clone(&rainbow_table);
        //let num_links = opts.num_links;
        let password_length = opts.password_length;
        let thread = thread::spawn(move || -> Result<()> {
            while let Ok(hash_to_crack) = rx_line.recv() {
                let mut current_hash = hash_to_crack.clone();
                let mut found = false;
                let mut final_password = String::new();
                for link_number in 0..link_length {
                    //this is the plain_text of hash need to check over and over again
                    //println!("{:?}", hex::encode(current_hash.clone())); 
                    let reduced_text = reduction_function(&current_hash, link_number, opts.password_length)?;
                    //println!("{reduced_text}"); 
                    //let mut hash = Vec::new();
                    for (start, end) in rainbow_table.iter() {
                        if &reduced_text == end {
                            for link in 0..link_length {
                                let hash = hash_password(algo_clone.clone(), start)?;
                                if hash == current_hash {
                                    final_password = reduction_function(&hash, link, password_length)?;
                                    found = true;
                                    break;
                                }
                            }
                        }
                        if found {
                            info!("Password found: {}", final_password);
                            tx_results.send(format!(
                                "{}\t{}",
                                hex::encode(&hash_to_crack),
                                final_password
                            ))?;
                            break;
                        }
                    }
                    if found {
                        break;
                    }
                    current_hash = hash_password(algo_clone.clone(), &reduced_text)?;
                }
            }
            Ok(())
        });
        threads.push(thread);
    }

    let mut buffer = vec![0u8; 16];
    //returns true if the result is ok to make sure buffer is correct size
    while reader.read_exact(&mut buffer).is_ok() {
        tx_line.send(buffer.clone())?;
    }

    // handles printing to file or stdout<defualt> based out-path paremter
    let print_thread = thread::spawn(move || -> Result<()> {
        if let Some(out_file) = opts.out_path {
            //OpenOptions::new() here would give more options but might not
            let mut out = File::create(out_file)?;
            info!("writing to file");
            while let Ok(hash) = rx_results.recv() {
                //write everything in buffer to file
                out.write_all(hash.as_bytes())?;
            }
            Ok(())
        } else {
            // let mut out = std::io::stdout().lock();
            info!("Writing to stdout");
            while let Ok(hash) = rx_results.recv() {
                //write everything in buffer to stdout
                //put lock in here for logging to stop it from hanging
                //gets the lock print the hash the releases the lock allowing logging to continue
                let mut out = std::io::stdout().lock();
                out.write_all(hash.as_bytes())?;
                drop(out);
            }

            Ok(())
        }
    });
    threads.push(print_thread);

    //thread clean up without using unwrap
    drop(tx_line);
    drop(tx_results);

    for thread in threads {
        thread
            .join()
            .map_err(|_e| anyhow!("Failed to join thread"))??;
    }
    Ok(())
}
