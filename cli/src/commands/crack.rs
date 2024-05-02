use anyhow::{anyhow, Result};
use clap::Args;
use crossbeam_channel::{Receiver, Sender};
use std::{
    cmp,
    fs::File,
    io::{BufRead, BufReader, Read, Write}, // rmvd Read, BufRead, BufReader,
    num::NonZeroUsize,
    path::PathBuf,
    sync::Arc,
    thread,
};
use tracing::info;
// loading bar if this thing starts to take very long

// use hashassin_core::gen_password;
// let pass = gen_password(params.0, params.1);   just set min max as password size to use this function
use hashassin_core::{hash_crack, hash_password, reduction_function, HashAlgo}; //use this to make the chains use md5 for now

#[derive(Args, Debug, Clone)]
pub(crate) struct CrackOpts {
    /// input file containing hashes to crack
    #[clap(long)]
    pub(crate) in_path: PathBuf,
    /// input file containing rainbow table
    #[clap(long)]
    pub(crate) rainbow_table: PathBuf,
    /// Number of threads to use
    #[clap(long, default_value = "1")]
    pub(crate) threads: NonZeroUsize,

    /// The path to output file
    #[clap(long)]
    pub(crate) out_path: Option<PathBuf>, //some(file) or none(stdout)

    /// The number of characters in the passwords for this rainbow table
    #[clap(long, default_value = "4")]
    pub(crate) password_length: NonZeroUsize,

    /// The number of links generated chains should have
    #[clap(long, default_value = "5")]
    pub(crate) num_links: NonZeroUsize,

    #[clap(long, default_value = "md5")]
    pub(crate) algorithm: HashAlgo,
}

pub(crate) fn crack(opts: CrackOpts) -> Result<()> {
    let input_file = File::open(opts.in_path)?;
    let mut reader = BufReader::new(input_file);

    let rainbow_table_file = File::open(opts.rainbow_table)?;
    let table_reader = BufReader::new(rainbow_table_file);
    
    let mut rainbow_table = Vec::new();

    for line in table_reader.lines() {
        let line = line?.to_string();
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() == 2 {
            info!("Rainbow Table Vector add start: {}, end:{}",parts[0].to_string(), parts[1].to_string());
            rainbow_table.push((parts[0].to_string(), parts[1].to_string()));
        }
    }
    // for (start, end) in rainbow_table.clone() {
    //     println!("start: {start}, end = {end}");
    // }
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
    let hash_size = get_hash_size(algo.clone());

    // this should make the rainbow table vector thread safe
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
                let results = hash_crack(hash_to_crack.clone(), rainbow_table.clone(), algo_clone.clone(), opts.num_links.into(),password_length)?;
                // let mut found = false;
                // for round in 0..opts.num_links.into() {
                //     let mut current_hash = hash_to_crack.clone();
                //     let mut final_password = String::new();
                //     for link_number in 0..opts.num_links.into() {
                //         //this is the plain_text of hash need to check over and over again
                //         let offset = (link_number + round).try_into()
                //             .map_err(|e| anyhow!("Could not convert link_number + round to a usize - might have something to do with NonZeroUsize- {:?}", e))?;
                //         //println!("link number + round = {offset}");
                //         let reduced_text = reduction_function(
                //             &current_hash,
                //             offset,
                //             opts.password_length,
                //             algo_clone.clone(),
                //         )?;
                //         // println!("current password in chain: {reduced_text}");
                //         //let mut hash = Vec::new();
                //         for (start, end) in rainbow_table.iter() {
                //             //println!("start = {start}, end = {end}");
                //             if reduced_text == *end {
                //                 let mut current_plaintext = start.clone();
                //                 for link in 0..opts.num_links.into() {
                //                     let hash =
                //                         hash_password(algo_clone.clone(), &current_plaintext)?;
                //                     if hash == hash_to_crack {
                //                         final_password = current_plaintext;
                //                         info!("hash cracked pass = {final_password}");
                //                         found = true;
                //                         break;
                //                     } else {
                //                         let link_u128 = link.try_into().map_err(|e| anyhow!("Error converting link to u128 - might be NonZeroUsize issue - {:?}", e))?;
                //                         current_plaintext = reduction_function(
                //                             &hash,
                //                             link_u128,
                //                             password_length,
                //                             algo_clone.clone(),
                //                         )?;
                //                     }
                //                 }
                //             }
                //             if found {
                //                 let cracked_hash = hex::encode(&hash_to_crack);
                //                 //println!("Password found: {}\t{}", cracked_hash, final_password);
                //                 tx_results
                //                     .send(format!("{}\t{}\n", cracked_hash, final_password))?;
                //                 break;
                //             }
                //         }
                //         if found {
                //             break;
                //         }
                //         current_hash = hash_password(algo_clone.clone(), &reduced_text)?;
                //     }
                //     if found {
                //         break;
                //     }
                // }
                // if !found {
                //     // Send a specific message if no password is found
                //     tx_results.send(format!(
                //         "{}\tPassword not found\n",
                //         hex::encode(&hash_to_crack)
                //     ))?;
                // }
            tx_results.send(results);
            }
            Ok(())
        });
        threads.push(thread);
    }
    //this will hang if input is not 16 byte hash maybe add something to output error
    let mut buffer = vec![0u8; hash_size?];
    // returns true if the result is ok to make sure buffer is correct size
    while reader.read_exact(&mut buffer).is_ok() {
        tx_line.send(buffer.clone())?;
        let tmp = hex::encode(buffer.clone());
        info!("sending hash {tmp}");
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

fn get_hash_size(algo: HashAlgo) -> Result<usize> {
    let ret = match algo {
        HashAlgo::Md5 => 16,
        HashAlgo::Sha256 => 32,
        _ => return Err(anyhow!("currently only accepts md5 and sha256")),
    };
    Ok(ret)
}
